<?php

/**
 * Authentication endpoint
 * Handles OAuth login and token refresh
 */

require_once '../common.php';

// Set CORS headers first
setCorsHeaders();

// Handle OPTIONS request explicitly
if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(200);
    exit();
}

try {
    $method = $_SERVER['REQUEST_METHOD'];
    $data = getRequestData();

    logDebug('Auth endpoint called', ['method' => $method, 'data' => $data]);

    if ($method === 'POST') {
        $action = $data['action'] ?? 'login';

        if ($action === 'login') {
            // Login with username and password
            $email = $data['email'] ?? $data['username'] ?? null;
            $password = $data['password'] ?? null;

            if (!$email || !$password) {
                sendErrorResponse('Email and password are required');
            }

            // Method 1: Try the primary OAuth client implementation
            require_once '../src/PanasonicOAuthClient.php';
            try {
                $oauth = new PanasonicOAuthClient();
                $tokens = $oauth->authenticate($email, $password);

                sendJsonResponse([
                    'access_token' => $tokens['access_token'],
                    'refresh_token' => $tokens['refresh_token'],
                    'expires_in' => $tokens['expires_in'],
                    'token_type' => 'Bearer',
                    'method' => 'PanasonicOAuthClient'
                ]);
            } catch (Exception $e) {
                $result1 = ['success' => false, 'error' => $e->getMessage()];
            }

            // Method 2: Try Server-side OAuth (most reliable fallback)
            $serverOAuth = new PanasonicServerOAuth();
            $result2 = $serverOAuth->authenticate($email, $password);
            if ($result2['success']) {
                sendJsonResponse($result2);
            }

            // Method 3: Fallback to ROPC authentication
            $result3 = tryROPCAuthentication($email, $password);
            if ($result3['success']) {
                sendJsonResponse($result3['data']);
            }

            // If we get here, all methods failed - provide detailed error report
            sendErrorResponse('All authentication methods failed. Details: ' . json_encode([
                'method1_oauth_client' => $result1['error'] ?? 'Unknown error',
                'method2_server_oauth' => $result2['error'] ?? 'Unknown error',
                'method3_ropc_auth' => $result3['error'] ?? 'Unknown error'
            ]));
        } elseif ($action === 'refresh') {
            // Refresh token
            $refreshToken = $data['refresh_token'] ?? null;

            if (!$refreshToken) {
                sendErrorResponse('Refresh token is required');
            }

            $result = tryTokenRefresh($refreshToken);
            if ($result['success']) {
                sendJsonResponse($result['data']);
            } else {
                sendErrorResponse('Token refresh failed: ' . $result['error']);
            }
        } else {
            sendErrorResponse('Invalid action. Use "login" or "refresh"');
        }
    } else {
        sendErrorResponse('Method not allowed', 405);
    }
} catch (Exception $e) {
    logDebug('Auth endpoint error', ['error' => $e->getMessage()]);
    sendErrorResponse($e->getMessage(), 500);
}

/**
 * Try Resource Owner Password Credentials flow
 */
function tryROPCAuthentication($username, $password)
{
    $data = [
        'client_id' => 'Xmy6xIYIitMxngjB2rHvlm6HSDNnaMJx',
        'username' => $username,
        'password' => $password,
        'scope' => 'openid offline_access comfortcloud.control a2w.control',
        'audience' => 'https://digital.panasonic.com/Xmy6xIYIitMxngjB2rHvlm6HSDNnaMJx/api/v1/',
        'grant_type' => 'password',
        'connection' => 'PanasonicID-Authentication'
    ];

    $ch = curl_init();
    curl_setopt_array($ch, [
        CURLOPT_URL => 'https://authglb.digital.panasonic.com/oauth/token',
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_POST => true,
        CURLOPT_POSTFIELDS => json_encode($data),
        CURLOPT_HTTPHEADER => [
            'Content-Type: application/json',
            'Auth0-Client: eyJuYW1lIjoiQXV0aDAuQW5kcm9pZCIsImVudiI6eyJhbmRyb2lkIjoiMzAifSwidmVyc2lvbiI6IjIuOS4zIn0=',
            'User-Agent: okhttp/4.10.0'
        ],
        CURLOPT_TIMEOUT => 30,
        CURLOPT_SSL_VERIFYPEER => false
    ]);

    $response = curl_exec($ch);
    $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $curlError = curl_error($ch);
    curl_close($ch);

    if ($curlError) {
        return ['success' => false, 'error' => 'ROPC cURL error: ' . $curlError];
    }

    if ($httpCode === 200) {
        $decoded = json_decode($response, true);
        if (isset($decoded['access_token'])) {
            return [
                'success' => true,
                'data' => [
                    'access_token' => $decoded['access_token'],
                    'refresh_token' => $decoded['refresh_token'] ?? null,
                    'expires_in' => $decoded['expires_in'] ?? 86400,
                    'token_type' => 'Bearer',
                    'method' => 'ROPC'
                ]
            ];
        } else {
            return ['success' => false, 'error' => 'ROPC no access_token in response: ' . $response];
        }
    }

    return ['success' => false, 'error' => 'ROPC failed: HTTP ' . $httpCode . ' Response: ' . substr($response, 0, 200)];
}

/**
 * Try direct token endpoint with different parameters
 */
function tryDirectTokenEndpoint($username, $password)
{
    $data = [
        'client_id' => 'Xmy6xIYIitMxngjB2rHvlm6HSDNnaMJx',
        'username' => $username,
        'password' => $password,
        'scope' => 'openid',
        'grant_type' => 'http://auth0.com/oauth/grant-type/password-realm',
        'realm' => 'PanasonicID-Authentication'
    ];

    $ch = curl_init();
    curl_setopt_array($ch, [
        CURLOPT_URL => 'https://authglb.digital.panasonic.com/oauth/token',
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_POST => true,
        CURLOPT_POSTFIELDS => json_encode($data),
        CURLOPT_HTTPHEADER => [
            'Content-Type: application/json',
            'Auth0-Client: eyJuYW1lIjoiQXV0aDAuQW5kcm9pZCIsImVudiI6eyJhbmRyb2lkIjoiMzAifSwidmVyc2lvbiI6IjIuOS4zIn0=',
            'User-Agent: okhttp/4.10.0'
        ],
        CURLOPT_TIMEOUT => 30,
        CURLOPT_SSL_VERIFYPEER => false
    ]);

    $response = curl_exec($ch);
    $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $curlError = curl_error($ch);
    curl_close($ch);

    if ($curlError) {
        return ['success' => false, 'error' => 'Direct token cURL error: ' . $curlError];
    }

    if ($httpCode === 200) {
        $decoded = json_decode($response, true);
        if (isset($decoded['access_token'])) {
            return [
                'success' => true,
                'data' => [
                    'access_token' => $decoded['access_token'],
                    'refresh_token' => $decoded['refresh_token'] ?? null,
                    'expires_in' => $decoded['expires_in'] ?? 86400,
                    'token_type' => 'Bearer',
                    'method' => 'Direct Token'
                ]
            ];
        } else {
            return ['success' => false, 'error' => 'Direct token no access_token in response: ' . $response];
        }
    }

    return ['success' => false, 'error' => 'Direct token failed: HTTP ' . $httpCode . ' Response: ' . substr($response, 0, 200)];
}

/**
 * Try to refresh token
 */
function tryTokenRefresh($refreshToken)
{
    $data = [
        'grant_type' => 'refresh_token',
        'client_id' => 'Xmy6xIYIitMxngjB2rHvlm6HSDNnaMJx',
        'refresh_token' => $refreshToken
    ];

    $ch = curl_init();
    curl_setopt_array($ch, [
        CURLOPT_URL => 'https://authglb.digital.panasonic.com/oauth/token',
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_POST => true,
        CURLOPT_POSTFIELDS => json_encode($data),
        CURLOPT_HTTPHEADER => [
            'Content-Type: application/json',
            'Auth0-Client: eyJuYW1lIjoiQXV0aDAuQW5kcm9pZCIsImVudiI6eyJhbmRyb2lkIjoiMzAifSwidmVyc2lvbiI6IjIuOS4zIn0=',
            'User-Agent: okhttp/4.10.0'
        ],
        CURLOPT_TIMEOUT => 30,
        CURLOPT_SSL_VERIFYPEER => false
    ]);

    $response = curl_exec($ch);
    $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);

    if ($httpCode === 200) {
        $decoded = json_decode($response, true);
        if (isset($decoded['access_token'])) {
            return [
                'success' => true,
                'data' => [
                    'access_token' => $decoded['access_token'],
                    'refresh_token' => $decoded['refresh_token'] ?? $refreshToken,
                    'expires_in' => $decoded['expires_in'] ?? 86400,
                    'token_type' => 'Bearer'
                ]
            ];
        }
    }

    return ['success' => false, 'error' => 'Token refresh failed: HTTP ' . $httpCode];
}