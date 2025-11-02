<?php

/**
 * Status endpoint
 * Provides API status and health check
 */

require_once '../common.php';

// Handle OPTIONS request explicitly
if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    setCorsHeaders();
    http_response_code(200);
    exit();
}

try {
    $method = $_SERVER['REQUEST_METHOD'];

    if ($method === 'GET') {
        sendJsonResponse([
            'success' => true,
            'message' => 'Panasonic Comfort Cloud API is running',
            'data' => [
                'version' => '1.0.0',
                'status' => 'healthy',
                'endpoints' => [
                    'auth' => '/auth',
                    'devices' => '/devices',
                    'control' => '/control',
                    'status' => '/status'
                ],
                'timestamp' => date('c')
            ]
        ]);
    } else {
        sendErrorResponse('Method not allowed', 405);
    }
} catch (Exception $e) {
    logDebug('Status endpoint error', ['error' => $e->getMessage()]);
    sendErrorResponse($e->getMessage(), 500);
}