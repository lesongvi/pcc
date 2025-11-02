<?php

/**
 * Server-side OAuth Client for Panasonic
 * This handles the OAuth flow entirely on the server side to avoid CORS issues
 */
class PanasonicServerOAuth
{
    private const BASE_URL = 'https://authglb.digital.panasonic.com';
    private const CLIENT_ID = 'Xmy6xIYIitMxngjB2rHvlm6HSDNnaMJx';
    private const OAUTH_CLIENT_ID = 'eyJuYW1lIjoiQXV0aDAuQW5kcm9pZCIsImVudiI6eyJhbmRyb2lkIjoiMzAifSwidmVyc2lvbiI6IjIuOS4zIn0=';
    private const REDIRECT_URL = 'panasonic-iot-cfc://authglb.digital.panasonic.com/android/com.panasonic.ACCsmart/callback';

    private $cookieJar;

    public function initializeCookieJar()
    {
        if (!$this->cookieJar) {
            $this->cookieJar = tempnam(sys_get_temp_dir(), 'panasonic_oauth_');
        }
    }

    public function authenticate($username, $password)
    {
        try {
            // Create temporary cookie jar for this session
            $this->cookieJar = tempnam(sys_get_temp_dir(), 'panasonic_oauth_');

            // Step 1: Initialize OAuth flow
            $codeVerifier = $this->generateCodeVerifier();
            $codeChallenge = $this->generateCodeChallenge($codeVerifier);

            // Step 2: Get authorization URL (this will redirect to login page)
            $authResult = $this->startAuthorization($codeChallenge);

            // Step 3: Submit credentials directly to the login endpoint
            $loginResult = $this->submitCredentials($username, $password, $authResult);

            // Step 4: Extract authorization code from the redirect
            $authCode = $this->extractAuthCode($loginResult);

            // Step 5: Exchange authorization code for tokens
            $tokens = $this->exchangeCodeForTokens($authCode, $codeVerifier);

            return [
                'success' => true,
                'access_token' => $tokens['access_token'],
                'refresh_token' => $tokens['refresh_token'],
                'expires_in' => $tokens['expires_in'] ?? 86400,
                'token_type' => 'Bearer',
                'method' => 'Server OAuth'
            ];
        } catch (Exception $e) {
            return [
                'success' => false,
                'error' => $e->getMessage(),
                'debug_info' => [
                    'step' => $this->getCurrentStep($e->getMessage()),
                    'cookie_jar_exists' => file_exists($this->cookieJar ?? ''),
                    'error_details' => $e->getMessage()
                ]
            ];
        } finally {
            // Clean up cookie jar
            if ($this->cookieJar && file_exists($this->cookieJar)) {
                unlink($this->cookieJar);
            }
        }
    }

    private function getCurrentStep($errorMessage)
    {
        if (strpos($errorMessage, 'CSRF') !== false) {
            return 'CSRF extraction';
        } elseif (strpos($errorMessage, 'authorization code') !== false) {
            return 'Auth code extraction';
        } elseif (strpos($errorMessage, 'Token exchange') !== false) {
            return 'Token exchange';
        } else {
            return 'Unknown';
        }
    }

    public function startAuthorization($codeChallenge)
    {
        // Initialize cookie jar if not already done
        $this->initializeCookieJar();
        
        $state = $this->generateRandomString(32);

        $params = [
            'response_type' => 'code',
            'client_id' => self::CLIENT_ID,
            'redirect_uri' => self::REDIRECT_URL,
            'scope' => 'openid offline_access comfortcloud.control a2w.control',
            'audience' => 'https://digital.panasonic.com/' . self::CLIENT_ID . '/api/v1/',
            'state' => $state,
            'code_challenge' => $codeChallenge,
            'code_challenge_method' => 'S256',
            'auth0Client' => self::OAUTH_CLIENT_ID
        ];

        $url = self::BASE_URL . '/authorize?' . http_build_query($params);

        // Follow redirects to get to the actual login page
        $response = $this->makeRequest($url, 'GET');

        // Follow any redirects to get to the login form
        $maxRedirects = 5;
        $redirectCount = 0;

        while (isset($response['location']) && $redirectCount < $maxRedirects) {
            $redirectUrl = $response['location'];
            $response = $this->makeRequest($redirectUrl, 'GET');
            $redirectCount++;
        }

        return [
            'state' => $state,
            'response' => $response,
            'oauth_params' => $params
        ];
    }

    public function submitCredentials($username, $password, $authResult)
    {
        // Extract CSRF token from the authorization response
        $csrf = $this->extractCSRFFromResponse($authResult['response']);

        if (!$csrf) {
            // If we can't find CSRF in the response, try to get the login page directly
            $loginPageResponse = $this->makeRequest('/login', 'GET');
            $csrf = $this->extractCSRFFromResponse($loginPageResponse);

            if (!$csrf) {
                throw new Exception('Could not extract CSRF token from authorization response or login page. Response code: ' .
                    ($authResult['response']['code'] ?? 'unknown') . ', Body contains: ' .
                    (substr($authResult['response']['body'] ?? '', 0, 200) . '...'));
            }
        }

        // Extract additional parameters from the form if available
        $extraParams = $this->extractFormParams($authResult['response']);

        $data = [
            'client_id' => self::CLIENT_ID,
            'redirect_uri' => self::REDIRECT_URL,
            'tenant' => 'pdpauthglb-a1',
            'response_type' => 'code',
            'scope' => 'openid offline_access comfortcloud.control a2w.control',
            'audience' => 'https://digital.panasonic.com/' . self::CLIENT_ID . '/api/v1/',
            '_csrf' => $csrf,
            'state' => $authResult['state'],
            '_intstate' => 'deprecated',
            'username' => $username,
            'password' => $password,
            'lang' => 'en',
            'connection' => 'PanasonicID-Authentication'
        ];

        // Merge any additional form parameters
        $data = array_merge($data, $extraParams);

        $response = $this->makeRequest('/usernamepassword/login', 'POST', $data, [
            'Content-Type: application/x-www-form-urlencoded',
            'Referer: ' . self::BASE_URL . '/usernamepassword/login'
        ]);

        return $response;
    }

    private function extractAuthCode($loginResponse)
    {
        // Look for authorization code in the response
        if (isset($loginResponse['location'])) {
            $location = $loginResponse['location'];

            // Follow redirect if needed
            if (strpos($location, 'http') === 0) {
                $redirectResponse = $this->makeRequest($location, 'GET');
                if (isset($redirectResponse['location'])) {
                    $location = $redirectResponse['location'];
                }
            }

            // Extract code from callback URL
            if (preg_match('/code=([^&]+)/', $location, $matches)) {
                return $matches[1];
            }
        }

        // Check for hidden form with WA (continue) action
        if (isset($loginResponse['body'])) {
            $body = $loginResponse['body'];

            // Look for continue form
            if (preg_match('/<form[^>]*action="([^"]*)"[^>]*>.*?<input[^>]*name="wa"[^>]*value="([^"]*)".*?<\/form>/s', $body, $matches)) {
                $continueUrl = html_entity_decode($matches[1]);
                $waValue = $matches[2];

                // Submit continue form
                $continueResponse = $this->makeRequest($continueUrl, 'POST', ['wa' => $waValue], [
                    'Content-Type: application/x-www-form-urlencoded'
                ]);

                if (isset($continueResponse['location'])) {
                    if (preg_match('/code=([^&]+)/', $continueResponse['location'], $codeMatches)) {
                        return $codeMatches[1];
                    }
                }
            }
        }

        throw new Exception('Could not extract authorization code from login response');
    }

    private function exchangeCodeForTokens($code, $codeVerifier)
    {
        $data = [
            'grant_type' => 'authorization_code',
            'client_id' => self::CLIENT_ID,
            'code' => $code,
            'redirect_uri' => self::REDIRECT_URL,
            'code_verifier' => $codeVerifier
        ];

        $response = $this->makeRequest('/oauth/token', 'POST', $data, [
            'Content-Type: application/json',
            'Auth0-Client: ' . self::OAUTH_CLIENT_ID
        ], false); // JSON mode

        if (!isset($response['access_token'])) {
            throw new Exception('Token exchange failed: ' . json_encode($response));
        }

        return $response;
    }

    private function extractFormParams($response)
    {
        $params = [];

        if (isset($response['body'])) {
            $body = $response['body'];

            // Extract hidden form fields that might be needed
            if (preg_match_all('/<input[^>]*type="hidden"[^>]*name="([^"]*)"[^>]*value="([^"]*)"[^>]*>/i', $body, $matches, PREG_SET_ORDER)) {
                foreach ($matches as $match) {
                    $name = $match[1];
                    $value = $match[2];

                    // Skip CSRF token as we handle it separately
                    if ($name !== '_csrf' && $name !== 'csrf_token') {
                        $params[$name] = $value;
                    }
                }
            }
        }

        return $params;
    }

    private function extractCSRFFromResponse($response)
    {
        $csrf = null;

        // Method 1: Look for CSRF in Set-Cookie headers
        if (isset($response['headers'])) {
            // Try different cookie patterns
            if (preg_match('/Set-Cookie:.*?_csrf=([^;,\s]+)/i', $response['headers'], $matches)) {
                $csrf = $matches[1];
            } elseif (preg_match('/Set-Cookie:.*?csrf[_-]?token=([^;,\s]+)/i', $response['headers'], $matches)) {
                $csrf = $matches[1];
            }
        }

        // Method 2: Look for CSRF in hidden input fields
        if (!$csrf && isset($response['body'])) {
            $body = $response['body'];

            // Try different input patterns
            if (preg_match('/<input[^>]*name="_csrf"[^>]*value="([^"]*)"[^>]*>/i', $body, $matches)) {
                $csrf = $matches[1];
            } elseif (preg_match('/<input[^>]*value="([^"]*)"[^>]*name="_csrf"[^>]*>/i', $body, $matches)) {
                $csrf = $matches[1];
            } elseif (preg_match('/<input[^>]*name="csrf[_-]?token"[^>]*value="([^"]*)"[^>]*>/i', $body, $matches)) {
                $csrf = $matches[1];
            } elseif (preg_match('/<input[^>]*value="([^"]*)"[^>]*name="csrf[_-]?token"[^>]*>/i', $body, $matches)) {
                $csrf = $matches[1];
            }
        }

        // Method 3: Look for CSRF in meta tags
        if (!$csrf && isset($response['body'])) {
            $body = $response['body'];
            if (preg_match('/<meta[^>]*name="csrf[_-]?token"[^>]*content="([^"]*)"[^>]*>/i', $body, $matches)) {
                $csrf = $matches[1];
            } elseif (preg_match('/<meta[^>]*content="([^"]*)"[^>]*name="csrf[_-]?token"[^>]*>/i', $body, $matches)) {
                $csrf = $matches[1];
            }
        }

        // Method 4: Look for CSRF in JavaScript variables
        if (!$csrf && isset($response['body'])) {
            $body = $response['body'];
            if (preg_match('/window\._csrf\s*=\s*[\'"]([^\'"]*)[\'"];?/i', $body, $matches)) {
                $csrf = $matches[1];
            } elseif (preg_match('/var\s+_csrf\s*=\s*[\'"]([^\'"]*)[\'"];?/i', $body, $matches)) {
                $csrf = $matches[1];
            }
        }

        return $csrf;
    }

    private function makeRequest($url, $method = 'GET', $data = null, $headers = [], $formMode = true)
    {
        if (strpos($url, 'http') !== 0) {
            $url = self::BASE_URL . $url;
        }

        $ch = curl_init();
        curl_setopt_array($ch, [
            CURLOPT_URL => $url,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_HEADER => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_MAXREDIRS => 0,
            CURLOPT_TIMEOUT => 30,
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_COOKIEJAR => $this->cookieJar,
            CURLOPT_COOKIEFILE => $this->cookieJar,
            CURLOPT_SSL_VERIFYPEER => false,
            CURLOPT_USERAGENT => 'okhttp/4.10.0'
        ]);

        // Default headers
        $defaultHeaders = [
            'Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            'Accept-Language: en-US,en;q=0.5',
            'Cache-Control: no-cache'
        ];

        $allHeaders = array_merge($defaultHeaders, $headers);
        curl_setopt($ch, CURLOPT_HTTPHEADER, $allHeaders);

        if ($data && $method === 'POST') {
            if ($formMode) {
                curl_setopt($ch, CURLOPT_POSTFIELDS, http_build_query($data));
            } else {
                curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($data));
            }
        }

        $response = curl_exec($ch);
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $headerSize = curl_getinfo($ch, CURLINFO_HEADER_SIZE);

        if (curl_error($ch)) {
            $error = curl_error($ch);
            curl_close($ch);
            throw new Exception("cURL Error: $error");
        }

        curl_close($ch);

        $headers = substr($response, 0, $headerSize);
        $body = substr($response, $headerSize);

        // Extract location header
        $location = null;
        if (preg_match('/Location:\s*(.+)/i', $headers, $matches)) {
            $location = trim($matches[1]);
        }

        $result = [
            'code' => $httpCode,
            'headers' => $headers,
            'body' => $body,
            'location' => $location
        ];

        // If it's a JSON response, decode it
        if (!$formMode && $body) {
            $decoded = json_decode($body, true);
            if (json_last_error() === JSON_ERROR_NONE) {
                return $decoded;
            }
        }

        return $result;
    }

    public function generateCodeVerifier()
    {
        return $this->generateRandomString(128);
    }

    public function generateCodeChallenge($verifier)
    {
        return rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');
    }

    private function generateRandomString($length)
    {
        $characters = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~';
        $result = '';
        for ($i = 0; $i < $length; $i++) {
            $result .= $characters[random_int(0, strlen($characters) - 1)];
        }
        return $result;
    }

    public function refreshToken($refreshToken)
    {
        try {
            $data = [
                'grant_type' => 'refresh_token',
                'client_id' => self::CLIENT_ID,
                'refresh_token' => $refreshToken
            ];

            $response = $this->makeRequest('/oauth/token', 'POST', $data, [
                'Content-Type: application/json',
                'Auth0-Client: ' . self::OAUTH_CLIENT_ID
            ], false);

            if (!isset($response['access_token'])) {
                throw new Exception('Token refresh failed');
            }

            return [
                'access_token' => $response['access_token'],
                'refresh_token' => $response['refresh_token'] ?? $refreshToken,
                'expires_in' => $response['expires_in'] ?? 86400
            ];
        } catch (Exception $e) {
            throw new Exception('Token refresh failed: ' . $e->getMessage());
        }
    }
}