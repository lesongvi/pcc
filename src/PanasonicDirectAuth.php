<?php

/**
 * Direct Panasonic Authentication (bypasses browser OAuth)
 * 
 * This uses the same API calls that the mobile app makes
 */
class PanasonicDirectAuth
{
    private const BASE_URL = 'https://authglb.digital.panasonic.com';
    private const CLIENT_ID = 'Xmy6xIYIitMxngjB2rHvlm6HSDNnaMJx';
    private const OAUTH_CLIENT_ID = 'eyJuYW1lIjoiQXV0aDAuQW5kcm9pZCIsImVudiI6eyJhbmRyb2lkIjoiMzAifSwidmVyc2lvbiI6IjIuOS4zIn0=';
    private const REDIRECT_URL = 'panasonic-iot-cfc://authglb.digital.panasonic.com/android/com.panasonic.ACCsmart/callback';

    /**
     * Authenticate using Resource Owner Password Credentials (ROPC) flow
     * This is what the mobile app actually uses
     */
    public function authenticate($username, $password)
    {
        try {
            // Step 1: Try direct password authentication (ROPC flow)
            $result = $this->authenticateWithPassword($username, $password);

            if ($result['success']) {
                return $result;
            }

            // Step 2: If ROPC fails, fall back to OAuth flow with custom state generation
            return $this->authenticateWithCustomOAuth($username, $password);
        } catch (Exception $e) {
            return [
                'success' => false,
                'error' => 'Authentication failed: ' . $e->getMessage()
            ];
        }
    }

    /**
     * Try Resource Owner Password Credentials flow (like mobile apps)
     */
    private function authenticateWithPassword($username, $password)
    {
        try {
            $data = [
                'client_id' => self::CLIENT_ID,
                'username' => $username,
                'password' => $password,
                'scope' => 'openid offline_access comfortcloud.control a2w.control',
                'audience' => 'https://digital.panasonic.com/' . self::CLIENT_ID . '/api/v1/',
                'grant_type' => 'password',
                'connection' => 'PanasonicID-Authentication'
            ];

            $response = $this->makeApiRequest('/oauth/token', 'POST', $data, [
                'Content-Type: application/json',
                'Auth0-Client: ' . self::OAUTH_CLIENT_ID,
                'User-Agent: okhttp/4.10.0'
            ]);

            if (isset($response['access_token'])) {
                return [
                    'success' => true,
                    'access_token' => $response['access_token'],
                    'refresh_token' => $response['refresh_token'] ?? null,
                    'expires_in' => $response['expires_in'] ?? 86400,
                    'method' => 'ROPC'
                ];
            }

            return [
                'success' => false,
                'error' => 'ROPC authentication failed: ' . ($response['error_description'] ?? 'Unknown error')
            ];
        } catch (Exception $e) {
            return [
                'success' => false,
                'error' => 'ROPC request failed: ' . $e->getMessage()
            ];
        }
    }

    /**
     * Custom OAuth flow that generates its own state parameter
     */
    private function authenticateWithCustomOAuth($username, $password)
    {
        try {
            $codeVerifier = $this->generateRandomString(32);
            $state = $this->generateRandomString(32); // Generate our own state

            // Step 1: Get CSRF token from login page (without relying on JavaScript)
            $csrf = $this->getCSRFTokenDirect();

            // Step 2: Submit login directly with our generated state
            $loginResult = $this->submitDirectLogin($username, $password, $csrf, $state, $codeVerifier);

            if (!$loginResult['success']) {
                return $loginResult;
            }

            // Step 3: Exchange code for tokens
            $tokens = $this->exchangeCodeForTokens($loginResult['code'], $codeVerifier);

            return [
                'success' => true,
                'access_token' => $tokens['access_token'],
                'refresh_token' => $tokens['refresh_token'],
                'expires_in' => $tokens['expires_in'] ?? 86400,
                'method' => 'Custom OAuth'
            ];
        } catch (Exception $e) {
            return [
                'success' => false,
                'error' => 'Custom OAuth failed: ' . $e->getMessage()
            ];
        }
    }

    /**
     * Get CSRF token by making a simple request to login page
     */
    private function getCSRFTokenDirect()
    {
        $ch = curl_init();
        curl_setopt_array($ch, [
            CURLOPT_URL => self::BASE_URL . '/usernamepassword/login',
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_HEADER => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_HTTPHEADER => [
                'User-Agent: okhttp/4.10.0',
                'Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'
            ],
            CURLOPT_COOKIEJAR => tempnam(sys_get_temp_dir(), 'csrf_cookies'),
            CURLOPT_TIMEOUT => 30,
            CURLOPT_SSL_VERIFYPEER => false
        ]);

        $response = curl_exec($ch);
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        if ($httpCode !== 200) {
            throw new Exception('Failed to get CSRF token: HTTP ' . $httpCode);
        }

        // Extract CSRF from Set-Cookie headers
        if (preg_match('/Set-Cookie:.*_csrf=([^;]+)/', $response, $matches)) {
            return $matches[1];
        }

        throw new Exception('CSRF token not found in response');
    }

    /**
     * Submit login form directly using username/password authentication endpoint
     */
    private function submitDirectLogin($username, $password, $csrf, $state, $codeVerifier)
    {
        try {
            // Calculate code challenge
            $hash = hash('sha256', $codeVerifier, true);
            $codeChallenge = rtrim(strtr(base64_encode($hash), '+/', '-_'), '=');

            // Direct authentication request
            $data = [
                'client_id' => self::CLIENT_ID,
                'connection' => 'PanasonicID-Authentication',
                'response_type' => 'code',
                'redirect_uri' => self::REDIRECT_URL,
                'scope' => 'openid offline_access comfortcloud.control a2w.control',
                'audience' => 'https://digital.panasonic.com/' . self::CLIENT_ID . '/api/v1/',
                'state' => $state,
                'code_challenge' => $codeChallenge,
                'code_challenge_method' => 'S256',
                'username' => $username,
                'password' => $password,
                '_csrf' => $csrf,
                'auth0Client' => self::OAUTH_CLIENT_ID
            ];

            $response = $this->makeApiRequest('/oauth/token', 'POST', $data, [
                'Content-Type: application/x-www-form-urlencoded',
                'User-Agent: okhttp/4.10.0'
            ], true);

            // Check if we got tokens directly
            if (isset($response['access_token'])) {
                return [
                    'success' => true,
                    'access_token' => $response['access_token'],
                    'refresh_token' => $response['refresh_token'],
                    'expires_in' => $response['expires_in'] ?? 86400
                ];
            }

            // Check if we got an authorization code
            if (isset($response['code'])) {
                return [
                    'success' => true,
                    'code' => $response['code']
                ];
            }

            return [
                'success' => false,
                'error' => 'No tokens or code received: ' . json_encode($response)
            ];
        } catch (Exception $e) {
            return [
                'success' => false,
                'error' => 'Direct login failed: ' . $e->getMessage()
            ];
        }
    }

    /**
     * Exchange authorization code for access tokens
     */
    private function exchangeCodeForTokens($code, $codeVerifier)
    {
        $data = [
            'grant_type' => 'authorization_code',
            'client_id' => self::CLIENT_ID,
            'code' => $code,
            'redirect_uri' => self::REDIRECT_URL,
            'code_verifier' => $codeVerifier
        ];

        $response = $this->makeApiRequest('/oauth/token', 'POST', $data, [
            'Content-Type: application/json',
            'Auth0-Client: ' . self::OAUTH_CLIENT_ID,
            'User-Agent: okhttp/4.10.0'
        ]);

        if (!isset($response['access_token'])) {
            throw new Exception('Token exchange failed: ' . json_encode($response));
        }

        return $response;
    }

    /**
     * Make API request
     */
    private function makeApiRequest($endpoint, $method = 'POST', $data = null, $headers = [], $formData = false)
    {
        $ch = curl_init();
        curl_setopt_array($ch, [
            CURLOPT_URL => self::BASE_URL . $endpoint,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_TIMEOUT => 30,
            CURLOPT_SSL_VERIFYPEER => false
        ]);

        if ($data && $method === 'POST') {
            if ($formData) {
                curl_setopt($ch, CURLOPT_POSTFIELDS, http_build_query($data));
            } else {
                curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($data));
            }
        }

        $response = curl_exec($ch);
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);

        if (curl_error($ch)) {
            $error = curl_error($ch);
            curl_close($ch);
            throw new Exception("cURL Error: $error");
        }

        curl_close($ch);

        $decoded = json_decode($response, true);

        // If response is not JSON, return raw response with status
        if (json_last_error() !== JSON_ERROR_NONE) {
            return [
                'http_code' => $httpCode,
                'raw_response' => $response
            ];
        }

        return $decoded;
    }

    /**
     * Generate random string
     */
    private function generateRandomString($length)
    {
        $characters = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~';
        $result = '';
        for ($i = 0; $i < $length; $i++) {
            $result .= $characters[random_int(0, strlen($characters) - 1)];
        }
        return $result;
    }

    /**
     * Refresh access token
     */
    public function refreshToken($refreshToken)
    {
        try {
            $data = [
                'grant_type' => 'refresh_token',
                'client_id' => self::CLIENT_ID,
                'refresh_token' => $refreshToken
            ];

            $response = $this->makeApiRequest('/oauth/token', 'POST', $data, [
                'Content-Type: application/json',
                'Auth0-Client: ' . self::OAUTH_CLIENT_ID,
                'User-Agent: okhttp/4.10.0'
            ]);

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