<?php

class PanasonicConfigExtractor
{
    const BASE_URL = 'https://authglb.digital.panasonic.com';
    const CLIENT_ID = 'Xmy6xIYIitMxngjB2rHvlm6HSDNnaMJx';
    const REDIRECT_URI = 'panasonic-iot-cfc://authglb.digital.panasonic.com/android/com.panasonic.ACCsmart/callback';
    const OAUTH_CLIENT_ID = 'eyJuYW1lIjoiQXV0aDAuQW5kcm9pZCIsImVudiI6eyJhbmRyb2lkIjoiMzAifSwidmVyc2lvbiI6IjIuOS4zIn0=';

    private $cookieJar;

    public function __construct()
    {
        $this->cookieJar = tempnam(sys_get_temp_dir(), 'panasonic_cookies');
    }

    public function __destruct()
    {
        if (file_exists($this->cookieJar)) {
            unlink($this->cookieJar);
        }
    }

    /**
     * Extract CSRF and state parameters from the OAuth authorization endpoint
     * This method properly handles the JavaScript SPA by extracting parameters from the base64 config
     */
    public function getCSRFAndState()
    {
        // Generate PKCE parameters
        $codeVerifier = $this->generateRandomString(128);
        $codeChallenge = rtrim(strtr(base64_encode(hash('sha256', $codeVerifier, true)), '+/', '-_'), '=');

        // Build authorization URL
        $params = [
            'audience' => 'https://digital.panasonic.com/' . self::CLIENT_ID . '/api/v1/',
            'scope' => 'openid offline_access comfortcloud.control a2w.control',
            'response_type' => 'code',
            'client_id' => self::CLIENT_ID,
            'redirect_uri' => self::REDIRECT_URI,
            'code_challenge' => $codeChallenge,
            'code_challenge_method' => 'S256',
            'state' => $this->generateRandomString(32)
        ];

        $authUrl = self::BASE_URL . '/authorize?' . http_build_query($params);

        // Make request to get the SPA response
        $ch = curl_init();
        curl_setopt($ch, CURLOPT_URL, $authUrl);
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($ch, CURLOPT_FOLLOWLOCATION, true);
        curl_setopt($ch, CURLOPT_COOKIEJAR, $this->cookieJar);
        curl_setopt($ch, CURLOPT_COOKIEFILE, $this->cookieJar);
        curl_setopt($ch, CURLOPT_HEADER, true);
        curl_setopt($ch, CURLOPT_USERAGENT, 'okhttp/4.10.0');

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

        // Extract CSRF token from cookies
        $csrf = $this->extractCSRFFromCookies($headers);

        // Extract state parameter from the base64 configuration in the HTML
        $state = $this->extractStateFromConfig($body);

        if (!$csrf) {
            throw new Exception('Failed to get CSRF token from response headers');
        }

        if (!$state) {
            throw new Exception('Failed to get state parameter from base64 configuration');
        }

        return [
            'csrf' => $csrf,
            'state' => $state,
            'code_verifier' => $codeVerifier,
            'code_challenge' => $codeChallenge
        ];
    }

    /**
     * Extract state parameter from the base64-encoded configuration in the meta tag
     */
    private function extractStateFromConfig($html)
    {
        // Look for the config meta tag
        if (preg_match('/name="config"\s+value="([^"]+)"/', $html, $matches)) {
            $configBase64 = $matches[1];
            $configJson = base64_decode($configBase64);
            $config = json_decode($configJson, true);

            if ($config) {
                // Try extraParams first
                if (isset($config['extraParams']['state'])) {
                    return $config['extraParams']['state'];
                }

                // Try internalOptions as backup
                if (isset($config['internalOptions']['state'])) {
                    return $config['internalOptions']['state'];
                }
            }
        }

        return null;
    }

    /**
     * Extract CSRF token from Set-Cookie headers
     */
    private function extractCSRFFromCookies($headers)
    {
        if (preg_match('/Set-Cookie:.*_csrf=([^;]+)/i', $headers, $matches)) {
            return $matches[1];
        }

        // Alternative patterns
        if (preg_match('/Set-Cookie:.*csrf[_-]?token=([^;]+)/i', $headers, $matches)) {
            return $matches[1];
        }

        return null;
    }

    /**
     * Get the complete configuration for debugging
     */
    public function getFullConfig()
    {
        $authUrl = self::BASE_URL . '/authorize?' . http_build_query([
            'audience' => 'https://digital.panasonic.com/' . self::CLIENT_ID . '/api/v1/',
            'scope' => 'openid offline_access comfortcloud.control a2w.control',
            'response_type' => 'code',
            'client_id' => self::CLIENT_ID,
            'redirect_uri' => self::REDIRECT_URI,
            'code_challenge' => 'test_challenge',
            'code_challenge_method' => 'S256',
            'state' => 'test_state'
        ]);

        $response = file_get_contents($authUrl);

        if (preg_match('/name="config"\s+value="([^"]+)"/', $response, $matches)) {
            $configBase64 = $matches[1];
            $configJson = base64_decode($configBase64);
            return json_decode($configJson, true);
        }

        return null;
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
}
