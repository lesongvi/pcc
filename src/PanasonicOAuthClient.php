<?php

/**
 * Panasonic Comfort Cloud OAuth Client
 * 
 * Handles OAuth 2.0 PKCE flow for Panasonic authentication
 */
class PanasonicOAuthClient
{
    private const BASE_URL = 'https://authglb.digital.panasonic.com';
    private const CLIENT_ID = 'Xmy6xIYIitMxngjB2rHvlm6HSDNnaMJx';
    private const OAUTH_CLIENT_ID = 'eyJuYW1lIjoiQXV0aDAuQW5kcm9pZCIsImVudiI6eyJhbmRyb2lkIjoiMzAifSwidmVyc2lvbiI6IjIuOS4zIn0=';
    private const REDIRECT_URL = 'panasonic-iot-cfc://authglb.digital.panasonic.com/android/com.panasonic.ACCsmart/callback';

    private $cookieJar;

    /**
     * Debug method to check what cookies are being stored
     */
    private function debugCookies($step = '')
    {
        if ($this->cookieJar && file_exists($this->cookieJar)) {
            $content = file_get_contents($this->cookieJar);

            // Parse and show cookies in readable format
            $lines = explode("\n", $content);
            foreach ($lines as $line) {
                $line = trim($line);
                if ($line && strpos($line, '#') !== 0) {
                    $parts = explode("\t", $line);
                    if (count($parts) >= 7) {
                        echo "  {$parts[0]} -> {$parts[5]}={$parts[6]}\n";
                    }
                }
            }
        }
    }

    public function authenticate($username, $password)
    {
        try {
            // Initialize cookie jar for session management
            $this->cookieJar = tempnam(sys_get_temp_dir(), 'panasonic_cookies');

            $codeVerifier = $this->generateRandomString(32);

            // Step 1: authorize - exactly matching Node.js authorize() method
            [$location, $state] = $this->authorize($codeVerifier);
            // $this->debugCookies('After authorize');

            // Step 2: authorizeRedirect - exactly matching Node.js authorizeRedirect() method
            [$csrf, $actualState] = $this->authorizeRedirect($location);
            // $this->debugCookies('After authorizeRedirect');

            // Step 3: login - exactly matching Node.js login() method
            $parameters = $this->loginNode($username, $password, $csrf, $actualState ?: $state);
            // $this->debugCookies('After login');

            // Step 4: loginCallback - exactly matching Node.js loginCallback() method
            $loginLocation = $this->loginCallbackNode($parameters);
            // $this->debugCookies('After loginCallback');

            // Step 5: loginRedirect - exactly matching Node.js loginRedirect() method
            $code = $this->loginRedirect($loginLocation);
            // $this->debugCookies('After loginRedirect');

            if (!$code) {
                throw new Exception('Failed to extract authorization code');
            }

            // Step 6: getNewToken - exactly matching Node.js getNewToken() method
            [$accessToken, $refreshToken] = $this->getNewToken($code, $codeVerifier);

            // Step 7: Get Client ID from Panasonic API (like Node.js getClientId)
            $clientId = $this->getClientId($accessToken);

            // Return complete token structure like Python implementation
            return [
                'access_token' => $accessToken,
                'refresh_token' => $refreshToken,
                'client_id' => $clientId,  // This is the acc_client_id from Panasonic API
                'scope' => 'openid offline_access comfortcloud.control a2w.control',
                'unix_timestamp_token_received' => time(),
                'expires_in' => 86400 // 24 hours
            ];
        } catch (Exception $e) {
            throw new Exception('OAuth authentication failed: ' . $e->getMessage());
        } finally {
            // Clean up cookie jar
            if ($this->cookieJar && file_exists($this->cookieJar)) {
                unlink($this->cookieJar);
            }
        }
    }

    /**
     * Get Auth0 client configuration (proxy CORS request)
     */
    public function getAuthConfig($clientId)
    {
        try {
            $url = "https://auth-pn.digital.panasonic.com/settings/{$clientId}/config";

            $ch = curl_init();
            curl_setopt_array($ch, [
                CURLOPT_URL => $url,
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_FOLLOWLOCATION => true,
                CURLOPT_HTTPHEADER => [
                    'Accept: application/json',
                    'Referer: https://authst-pn.digital.panasonic.com/',
                    'Origin: https://authst-pn.digital.panasonic.com',
                    'User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
                ],
                CURLOPT_SSL_VERIFYPEER => false,
                CURLOPT_TIMEOUT => 30
            ]);

            $response = curl_exec($ch);
            $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
            curl_close($ch);

            if ($httpCode !== 200) {
                return [
                    'success' => false,
                    'error' => 'Failed to get auth config: HTTP ' . $httpCode
                ];
            }

            $config = json_decode($response, true);
            if (!$config) {
                return [
                    'success' => false,
                    'error' => 'Invalid JSON response from config endpoint'
                ];
            }

            return [
                'success' => true,
                'config' => $config
            ];
        } catch (Exception $e) {
            return [
                'success' => false,
                'error' => 'Config request failed: ' . $e->getMessage()
            ];
        }
    }

    public function refreshToken($refreshToken, $previousTokenData = null)
    {
        $data = [
            'scope' => $previousTokenData['scope'] ?? 'openid offline_access comfortcloud.control a2w.control',
            'client_id' => self::CLIENT_ID,
            'refresh_token' => $refreshToken,
            'grant_type' => 'refresh_token',
        ];

        $response = $this->makeRequest('/oauth/token', 'POST', $data, [
            'Auth0-Client: ' . self::OAUTH_CLIENT_ID,
            'Content-Type: application/json',
            'User-Agent: okhttp/4.10.0',
        ]);

        if (!isset($response['access_token'])) {
            throw new Exception('Failed to refresh token');
        }

        return [
            'access_token' => $response['access_token'],
            'refresh_token' => $response['refresh_token'],
            'client_id' => $previousTokenData['client_id'] ?? null, // Preserve existing client_id
            'scope' => $response['scope'] ?? $data['scope'],
            'expires_in' => $response['expires_in'] ?? 86400
        ];
    }

    private function authorize($codeVerifier)
    {
        $state = $this->generateRandomString(20);
        $hash = hash('sha256', $codeVerifier, true);
        $codeChallenge = rtrim(strtr(base64_encode($hash), '+/', '-_'), '=');

        $params = [
            'scope' => 'openid offline_access comfortcloud.control a2w.control',
            'audience' => 'https://digital.panasonic.com/' . self::CLIENT_ID . '/api/v1/',
            'protocol' => 'oauth2',
            'response_type' => 'code',
            'code_challenge' => $codeChallenge,
            'code_challenge_method' => 'S256',
            'auth0Client' => self::OAUTH_CLIENT_ID,
            'client_id' => self::CLIENT_ID,
            'redirect_uri' => self::REDIRECT_URL,
            'state' => $state,
        ];

        $url = '/authorize?' . http_build_query($params);
        $response = $this->makeRequest($url, 'GET', null, [], false, true);

        // Handle both redirect and direct login page responses
        if (isset($response['location'])) {
            return [$response['location'], $state];
        } elseif (isset($response['body']) && strpos($response['body'], 'text/html') !== false) {
            // Direct login page - extract state from HTML
            preg_match('/name="state"[^>]*value="([^"]*)"/', $response['body'], $matches);
            $extractedState = $matches[1] ?? $state;
            return ['/usernamepassword/login', $extractedState];
        } elseif ($response['code'] == 302 && isset($response['headers'])) {
            // Extract location from headers manually
            if (preg_match('/location:\s*(.+)/i', $response['headers'], $matches)) {
                $location = trim($matches[1]);
                return [$location, $state];
            }
        }

        throw new Exception('Unexpected authorize response');
    }

    /**
     * Step 2: authorizeRedirect - exactly matching Node.js authorizeRedirect() method
     */
    private function authorizeRedirect($location)
    {
        $response = $this->makeRequest($location, 'GET', null, [], false, true);

        // Extract CSRF from Set-Cookie headers exactly like Node.js - THIS IS THE IMPORTANT ONE
        $csrf = null;
        // if (preg_match_all('/Set-Cookie:\s*([^=]+)=([^;]+)/', $response['headers'], $matches)) {
        //     for ($i = 0; $i < count($matches[1]); $i++) {
        //         if ($matches[1][$i] === '_csrf') {
        //             $csrf = $matches[2][$i];
        //             echo ">>> Found CSRF in Set-Cookie: $csrf\n";
        //             break;
        //         }
        //     }
        // }

        // Extract state from the HTML body exactly like Node.js
        $state = null;
        if (isset($response['body'])) {
            // Look for the config meta tag
            if (preg_match('/name="config"\s+value="([^"]+)"/', $response['body'], $matches)) {
                $configBase64 = $matches[1];
                $configJson = base64_decode($configBase64);
                $config = json_decode($configJson, true);
                if ($config) {
                    // csrf from extraParams
                    if (isset($config['extraParams']['_csrf'])) {
                        $csrf = $config['extraParams']['_csrf'];
                    }

                    // Try extraParams first for state
                    if (isset($config['extraParams']['state'])) {
                        $state = $config['extraParams']['state'];
                    }

                    // Try internalOptions as backup for state
                    if (!$state && isset($config['internalOptions']['state'])) {
                        $state = $config['internalOptions']['state'];
                    }
                }
            }
        }

        if (!$csrf) {
            throw new Exception('Failed to extract CSRF token from Set-Cookie headers');
        }

        return [$csrf, $state];
    }

    /**
     * Step 3: login - exactly matching Node.js login() method
     */
    private function loginNode($username, $password, $csrf, $state)
    {
        $data = [
            'client_id' => self::CLIENT_ID,
            'redirect_uri' => self::REDIRECT_URL,
            'tenant' => 'pdpauthglb-a1',
            'response_type' => 'code',
            'scope' => 'openid offline_access comfortcloud.control a2w.control',
            'audience' => 'https://digital.panasonic.com/' . self::CLIENT_ID . '/api/v1/',
            '_csrf' => $csrf,
            'state' => $state,
            '_intstate' => 'deprecated',
            'username' => $username,
            'password' => $password,
            'lang' => 'en',
            'connection' => 'PanasonicID-Authentication',
        ];

        $headers = [
            'Auth0-Client: ' . self::OAUTH_CLIENT_ID,
            'User-Agent: okhttp/4.10.0',
        ];

        $response = $this->makeRequest('/usernamepassword/login', 'POST', $data, $headers, true, false);

        // Parse hidden form fields exactly like the Python/Node.js implementations
        // - tolerate non-string responses from makeRequest
        // - decode HTML entities (wresult contains encoded data)
        $parameters = [];
        if (is_array($response) && isset($response['body'])) {
            $responseBody = $response['body'];
        } elseif (is_string($response)) {
            $responseBody = $response;
        } elseif (is_array($response)) {
            // Fallback: stringify arrays (only as last resort)
            $responseBody = json_encode($response);
        } else {
            $responseBody = (string) $response;
        }

        if ($responseBody) {
            if (preg_match_all('/<input[^>]*type="hidden"[^>]*name="([^\"]*)"[^>]*value="([^\"]*)"[^>]*>/i', $responseBody, $matches)) {
                for ($i = 0; $i < count($matches[1]); $i++) {
                    $name = $matches[1][$i];
                    $value = $matches[2][$i];
                    // Decode HTML entities so values like the JWT in wresult are correct
                    $value = html_entity_decode($value, ENT_QUOTES | ENT_HTML5, 'UTF-8');
                    $parameters[$name] = $value;
                }
            }
        }

        return $parameters;
    }

    /**
     * Step 4: loginCallback - exactly matching Node.js loginCallback() method
     */
    private function loginCallbackNode($parameters)
    {
        $response = $this->makeRequest('/login/callback', 'POST', $parameters, [
            'Content-Type: application/x-www-form-urlencoded',
            'User-Agent: Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Mobile Safari/537.36',
        ], true, true);

        return $response['location'] ?? null;
    }

    /**
     * Step 5: loginRedirect - exactly matching Node.js loginRedirect() method
     */
    private function loginRedirect($location)
    {
        $response = $this->makeRequest($location, 'GET', null, [], false, true);

        // Extract code from location header exactly like Node.js
        if (isset($response['location'])) {
            $urlParts = parse_url($response['location']);
            if (isset($urlParts['query'])) {
                parse_str($urlParts['query'], $params);
                return $params['code'] ?? null;
            }
        }

        return null;
    }

    /**
     * Step 6: getNewToken - exactly matching Node.js getNewToken() method
     */
    private function getNewToken($code, $codeVerifier)
    {
        $data = [
            'scope' => 'openid',
            'client_id' => self::CLIENT_ID,
            'grant_type' => 'authorization_code',
            'code' => $code,
            'redirect_uri' => self::REDIRECT_URL,
            'code_verifier' => $codeVerifier,
        ];

        $headers = [
            'Auth0-Client: ' . self::OAUTH_CLIENT_ID,
            'User-Agent: okhttp/4.10.0',
        ];

        $response = $this->makeRequest('/oauth/token', 'POST', $data, $headers, false, false);

        return [$response['access_token'], $response['refresh_token']];
    }

    /**
     * Step 7: Get Client ID from Panasonic API - exactly matching Node.js getClientId() method
     */
    private function getClientId($accessToken)
    {
        // Auto-detect latest app version from Play Store
        $appVersion = $this->updateAppVersion(true);

        // This is the second API call to get acc_client_id using the OAuth token
        $data = ['language' => 0];

        $headers = [
            'Accept' => 'application/json; charset=UTF-8',
            'Content-Type' => 'application/json',
            'User-Agent' => 'G-RAC',
            'X-APP-NAME' => 'Comfort Cloud',
            'X-APP-TIMESTAMP' => date('Y-m-d H:i:s'),
            'X-APP-TYPE' => '1',
            'X-APP-VERSION' => $appVersion,  // Use auto-detected version
            'X-CFC-API-KEY' => $this->generateCFCKey(date('Y-m-d H:i:s'), $accessToken),
            'X-User-Authorization-V2' => 'Bearer ' . $accessToken
        ];        // Call Panasonic API (different base URL!)
        $ch = curl_init();
        curl_setopt_array($ch, [
            CURLOPT_URL => 'https://accsmart.panasonic.com/auth/v2/login',
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => json_encode($data),
            CURLOPT_HTTPHEADER => $this->buildHeaders($headers),
            CURLOPT_USERAGENT => 'G-RAC',
            CURLOPT_TIMEOUT => 30
        ]);

        $response = curl_exec($ch);
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);

        if (curl_error($ch)) {
            $error = curl_error($ch);
            curl_close($ch);
            throw new Exception("getClientId cURL Error: $error");
        }

        curl_close($ch);

        if ($httpCode !== 200) {
            throw new Exception("getClientId failed with HTTP $httpCode: $response");
        }

        $responseData = json_decode($response, true);
        if (!isset($responseData['clientId'])) {
            throw new Exception('clientId not found in response: ' . $response);
        }

        return $responseData['clientId'];
    }

    /**
     * Generate CFC API Key - PHP implementation of Node.js CFCGenerator
     */
    private function generateCFCKey($timestamp, $token = null)
    {
        $fixedKey = '521325fb2dd486bf4831b47644317fca';
        $comfortCloud = 'Comfort Cloud';

        // Process timestamp like Node.js
        $date = new DateTime($timestamp . ' UTC');
        $timeDiff = $date->getTimestamp() * 1000; // Convert to milliseconds

        // Construct buffer components
        $components = [
            $comfortCloud,
            $fixedKey,
            (string)$timeDiff,
            'Bearer '
        ];

        if ($token) {
            $components[] = $token;
        }

        // Join components and hash
        $input = implode('', $components);
        $hash = hash('sha256', $input);

        // Insert 'cfc' at position 9
        $result = substr($hash, 0, 9) . 'cfc' . substr($hash, 9);

        return $result;
    }

    /**
     * Build HTTP headers array for cURL
     */
    private function buildHeaders($headers)
    {
        $curlHeaders = [];
        foreach ($headers as $key => $value) {
            $curlHeaders[] = "$key: $value";
        }
        return $curlHeaders;
    }

    /**
     * Auto-detect latest app version from Play Store
     * PHP implementation of Python _update_app_version() method
     */
    public function updateAppVersion($verbose = false)
    {
        try {
            $ch = curl_init();
            curl_setopt_array($ch, [
                CURLOPT_URL => 'https://play.google.com/store/apps/details?id=com.panasonic.ACCsmart',
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_FOLLOWLOCATION => true,
                CURLOPT_USERAGENT => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36',
                CURLOPT_TIMEOUT => 30,
                CURLOPT_SSL_VERIFYPEER => true
            ]);

            $response = curl_exec($ch);
            $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);

            if (curl_error($ch)) {
                throw new Exception(curl_error($ch));
            }

            curl_close($ch);

            if ($httpCode !== 200) {
                throw new Exception("HTTP $httpCode");
            }

            // Search for version pattern like Python regex: r'\[\"(\d+\.\d+\.\d+)\"\]'
            if (preg_match('/\["(\d+\.\d+\.\d+)"\]/', $response, $matches)) {
                $version = $matches[1];
                return $version;
            } else {
                return '1.22.0'; // fallback to default
            }
        } catch (Exception $e) {
            return '1.22.0'; // fallback to default
        }
    }

    private function getCSRFAndState($location)
    {
        if ($location === '/usernamepassword/login') {
            // Direct login flow - get CSRF and state from login page
            $response = $this->makeRequest('/usernamepassword/login', 'GET', null, [], false, true);
        } else {
            // Redirect flow - follow the redirect to get the login page
            $response = $this->makeRequest($location, 'GET', null, [], false, true);

            // If we get a redirect, follow it
            if ($response['code'] == 302 && isset($response['location'])) {
                $response = $this->makeRequest($response['location'], 'GET', null, [], false, true);
            }
        }

        // Extract CSRF token
        $csrf = $this->extractCSRFFromCookies($response['headers'] ?? '');

        // Extract state from the HTML body
        $state = null;
        // if (isset($response['body'])) {
        //     // Look for state in hidden input fields
        //     if (preg_match('/name="state"[^>]*value="([^"]*)"/', $response['body'], $matches)) {
        //         $state = $matches[1];
        //     }
        // }
        // get state from base64 config
        if (isset($response['body'])) {
            // Look for the config meta tag
            if (preg_match('/name="config"\s+value="([^"]+)"/', $response['body'], $matches)) {
                $configBase64 = $matches[1];
                $configJson = base64_decode($configBase64);
                $config = json_decode($configJson, true);
                if ($config) {
                    // Try extraParams first
                    if (isset($config['extraParams']['state'])) {
                        $state = $config['extraParams']['state'];
                    }

                    // Try internalOptions as backup
                    if (!$state && isset($config['internalOptions']['state'])) {
                        $state = $config['internalOptions']['state'];
                    }
                }
            }
        }

        if (!$csrf) {
            throw new Exception('Failed to get CSRF token from login page');
        }

        if (!$state) {
            throw new Exception('Failed to get state parameter from login page - page may not be fully loaded due to CORS issues');
        }

        return [$csrf, $state];
    }

    private function getCSRFToken($location)
    {
        if ($location === '/usernamepassword/login') {
            // Direct login flow - get CSRF from login page
            $response = $this->makeRequest('/usernamepassword/login', 'GET', null, [], false, true);
            $csrf = $this->extractCSRFFromCookies($response['headers'] ?? '');
            if (!$csrf) {
                throw new Exception('Failed to get CSRF token from login page');
            }
            return $csrf;
        }

        // Redirect flow - follow the redirect to get the login page
        $response = $this->makeRequest($location, 'GET', null, [], false, true);

        // If we get a redirect, follow it
        if ($response['code'] == 302 && isset($response['location'])) {
            $response = $this->makeRequest($response['location'], 'GET', null, [], false, true);
        }

        $csrf = $this->extractCSRFFromCookies($response['headers'] ?? '');
        if (!$csrf) {
            throw new Exception('Failed to get CSRF token from redirect location: ' . $location);
        }
        return $csrf;
    }

    private function extractCSRFFromCookies($headers)
    {
        // Try different CSRF token patterns
        $patterns = [
            '/Set-Cookie:.*_csrf=([^;]+)/',
            '/Set-Cookie:.*csrf=([^;]+)/',
            '/Set-Cookie:.*CSRF=([^;]+)/',
            '/Set-Cookie:.*csrfToken=([^;]+)/'
        ];

        foreach ($patterns as $pattern) {
            if (preg_match($pattern, $headers, $matches)) {
                return $matches[1];
            }
        }

        // Also check the cookie jar file for CSRF tokens
        if ($this->cookieJar && file_exists($this->cookieJar)) {
            $cookieContent = file_get_contents($this->cookieJar);
            if (preg_match('/\t_csrf\t([^\t\n]+)/', $cookieContent, $matches)) {
                return $matches[1];
            }
        }

        return null;
    }

    private function login($username, $password, $csrf, $state)
    {
        $data = [
            'client_id' => self::CLIENT_ID,
            'redirect_uri' => self::REDIRECT_URL,
            'tenant' => 'pdpauthglb-a1',
            'response_type' => 'code',
            'scope' => 'openid offline_access comfortcloud.control a2w.control',
            'audience' => 'https://digital.panasonic.com/' . self::CLIENT_ID . '/api/v1/',
            '_csrf' => $csrf,
            'state' => $state,
            '_intstate' => 'deprecated',
            'username' => $username,
            'password' => $password,
            'lang' => 'en',
            'connection' => 'PanasonicID-Authentication',
        ];

        $headers = [
            'Auth0-Client: ' . self::OAUTH_CLIENT_ID,
            'User-Agent: okhttp/4.10.0',
            'Referer: ' . self::BASE_URL . '/usernamepassword/login',
            'Origin: ' . self::BASE_URL,
        ];

        // Try the login with automatic redirect following to see if we can get the code directly
        $fullUrl = self::BASE_URL . '/usernamepassword/login';
        $ch = curl_init();
        curl_setopt_array($ch, [
            CURLOPT_URL => $fullUrl,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_HEADER => true,
            CURLOPT_FOLLOWLOCATION => true,  // Follow redirects automatically
            CURLOPT_MAXREDIRS => 10,
            CURLOPT_TIMEOUT => 30,
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => http_build_query($data),
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_ENCODING => '',
            CURLOPT_COOKIEJAR => $this->cookieJar,
            CURLOPT_COOKIEFILE => $this->cookieJar,
        ]);

        $defaultHeaders = [
            'Host: authglb.digital.panasonic.com',
            'Content-Type: application/x-www-form-urlencoded',
            'Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            'Accept-Language: en-US,en;q=0.5',
            'Accept-Encoding: gzip, deflate',
            'Connection: keep-alive',
            'Upgrade-Insecure-Requests: 1',
        ];

        $allHeaders = array_merge($defaultHeaders, $headers);
        curl_setopt($ch, CURLOPT_HTTPHEADER, $allHeaders);

        $response = curl_exec($ch);
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $headerSize = curl_getinfo($ch, CURLINFO_HEADER_SIZE);
        $finalUrl = curl_getinfo($ch, CURLINFO_EFFECTIVE_URL);

        if (curl_error($ch)) {
            $error = curl_error($ch);
            curl_close($ch);
            throw new Exception("cURL Error during login: $error");
        }

        curl_close($ch);

        // Check if we got redirected to the callback URL with authorization code
        if (strpos($finalUrl, self::REDIRECT_URL) !== false) {
            $urlParts = parse_url($finalUrl);
            if (isset($urlParts['query'])) {
                parse_str($urlParts['query'], $params);
                if (isset($params['code'])) {
                    // Success! We got the authorization code directly
                    return ['direct_code' => $params['code']];
                }
            }
        }

        // If we didn't get a direct code, fall back to the traditional flow
        $headers = substr($response, 0, $headerSize);
        $body = substr($response, $headerSize);

        // Check for error responses
        if ($httpCode >= 400) {
            throw new Exception('Login failed with HTTP ' . $httpCode . ': ' . substr($body, 0, 200));
        }

        // Parse hidden form fields from response (traditional flow)
        $parameters = [];
        if ($body) {
            preg_match_all('/<input[^>]*type="hidden"[^>]*name="([^"]*)"[^>]*value="([^"]*)"[^>]*>/', $body, $matches);
            for ($i = 0; $i < count($matches[1]); $i++) {
                $parameters[$matches[1][$i]] = $matches[2][$i];
            }
        }

        return $parameters;
    }

    private function loginCallback($parameters)
    {
        // Add debug logging
        if (empty($parameters)) {
            throw new Exception('No parameters received from login form');
        }

        // Try to make the request more like a browser
        $response = $this->makeRequest('/login/callback', 'POST', $parameters, [
            'User-Agent: Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Mobile Safari/537.36',
            'Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            'Accept-Language: en-US,en;q=0.5',
            'Accept-Encoding: gzip, deflate',
            'Referer: ' . self::BASE_URL . '/usernamepassword/login',
            'Origin: ' . self::BASE_URL,
            'DNT: 1',
            'Connection: keep-alive',
            'Upgrade-Insecure-Requests: 1',
        ], true, true);

        // Handle different response codes
        if ($response['code'] == 302 && isset($response['location'])) {
            // This is expected - we should get a redirect
            return $response['location'];
        } elseif ($response['code'] == 200) {
            // If we get a 200, check if there's a form or error message
            if (isset($response['body'])) {
                if (strpos($response['body'], 'error') !== false) {
                    preg_match('/error_description=([^&]+)/', $response['body'], $matches);
                    $errorDesc = isset($matches[1]) ? urldecode($matches[1]) : 'Unknown error';
                    throw new Exception('OAuth login error: ' . $errorDesc);
                }
                // Look for JavaScript redirect or meta refresh
                if (preg_match('/window\.location\s*=\s*["\']([^"\']+)["\']/', $response['body'], $matches)) {
                    return $matches[1];
                }
                if (preg_match('/<meta[^>]*http-equiv=["\']refresh["\'][^>]*content=["\'][^;]*;url=([^"\']+)["\']/', $response['body'], $matches)) {
                    return $matches[1];
                }
            }
            throw new Exception('Unexpected 200 response from login callback. Body: ' . substr($response['body'], 0, 500));
        } else {
            throw new Exception('Login callback failed with HTTP ' . $response['code'] . ': ' . substr($response['body'], 0, 200));
        }
    }

    private function extractCode($location)
    {
        $response = $this->makeRequest($location, 'GET', null, [], false, true);

        if (isset($response['location'])) {
            $url = parse_url($response['location']);
            if (isset($url['query'])) {
                parse_str($url['query'], $params);
                return $params['code'] ?? null;
            }
        }

        return null;
    }

    private function getTokens($code, $codeVerifier)
    {
        $data = [
            'scope' => 'openid',
            'client_id' => self::CLIENT_ID,
            'grant_type' => 'authorization_code',
            'code' => $code,
            'redirect_uri' => self::REDIRECT_URL,
            'code_verifier' => $codeVerifier,
        ];

        $response = $this->makeRequest('/oauth/token', 'POST', $data, [
            'Auth0-Client: ' . self::OAUTH_CLIENT_ID,
            'User-Agent: okhttp/4.10.0',
            'Content-Type: application/json',
        ]);

        if (!isset($response['access_token'])) {
            throw new Exception('No access token in response');
        }

        return [$response['access_token'], $response['refresh_token']];
    }

    private function makeRequest($url, $method = 'GET', $data = null, $headers = [], $formData = false, $returnHeaders = false)
    {
        $fullUrl = strpos($url, 'http') === 0 ? $url : self::BASE_URL . $url;

        $ch = curl_init();
        curl_setopt_array($ch, [
            CURLOPT_URL => $fullUrl,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_HEADER => $returnHeaders,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_MAXREDIRS => 0,
            CURLOPT_TIMEOUT => 30,
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_ENCODING => '', // Accept gzip/deflate
        ]);

        // Use cookie jar for session management
        if ($this->cookieJar) {
            curl_setopt($ch, CURLOPT_COOKIEJAR, $this->cookieJar);
            curl_setopt($ch, CURLOPT_COOKIEFILE, $this->cookieJar);
        }

        // Add default headers
        $defaultHeaders = [
            'Host: authglb.digital.panasonic.com',
            'User-Agent: okhttp/4.10.0',
            'Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            'Accept-Language: en-US,en;q=0.5',
            'Accept-Encoding: gzip, deflate',
            'Connection: keep-alive',
            'Upgrade-Insecure-Requests: 1',
        ];

        $allHeaders = array_merge($defaultHeaders, $headers);
        curl_setopt($ch, CURLOPT_HTTPHEADER, $allHeaders);

        // Handle POST data
        if ($data && $method === 'POST') {
            if ($formData) {
                curl_setopt($ch, CURLOPT_POSTFIELDS, http_build_query($data));
                // Set content type for form data if not already set
                $hasContentType = false;
                foreach ($allHeaders as $header) {
                    if (strpos(strtolower($header), 'content-type:') === 0) {
                        $hasContentType = true;
                        break;
                    }
                }
                if (!$hasContentType) {
                    $allHeaders[] = 'Content-Type: application/x-www-form-urlencoded';
                    curl_setopt($ch, CURLOPT_HTTPHEADER, $allHeaders);
                }
            } else {
                curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($data));
                // Ensure JSON content type for JSON data
                $hasContentType = false;
                foreach ($allHeaders as $header) {
                    if (strpos(strtolower($header), 'content-type:') === 0) {
                        $hasContentType = true;
                        break;
                    }
                }
                if (!$hasContentType) {
                    $allHeaders[] = 'Content-Type: application/json';
                    curl_setopt($ch, CURLOPT_HTTPHEADER, $allHeaders);
                }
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

        if ($returnHeaders) {
            $headers = substr($response, 0, $headerSize);
            $body = substr($response, $headerSize);

            // Extract location header
            $location = null;
            if (preg_match('/Location:\s*(.+)/i', $headers, $matches)) {
                $location = trim($matches[1]);
            }

            return [
                'code' => $httpCode,
                'headers' => $headers,
                'body' => $body,
                'location' => $location
            ];
        }

        // Try to decode JSON response
        $decoded = json_decode($response, true);
        return $decoded ?? $response;
    }

    private function generateRandomString($length)
    {
        $characters = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
        $result = '';
        for ($i = 0; $i < $length; $i++) {
            $result .= $characters[random_int(0, strlen($characters) - 1)];
        }
        return $result;
    }
}