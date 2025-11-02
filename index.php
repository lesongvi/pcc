<?php

/**
 * Main API Index
 * Entry point for the Panasonic Comfort Cloud API
 */

require_once 'common.php';

// Handle OPTIONS request explicitly
if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    setCorsHeaders();
    http_response_code(200);
    exit();
}

// Simple router based on request path
$requestPath = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
$basePath = dirname($_SERVER['SCRIPT_NAME']);

// Remove base path from request path
if ($basePath !== '/') {
    $requestPath = substr($requestPath, strlen($basePath));
}

// Remove leading slash
$requestPath = ltrim($requestPath, '/');

// Handle Panasonic API proxy paths
if (strpos($requestPath, 'data/1.0/dapp/_/visblog/pcomfort-cloud/') === 0) {
    require_once 'endpoints/auth.php';
    exit;
}

if (strpos($requestPath, 'data/1.0/apps/') === 0) {
    require_once 'endpoints/devices.php';
    exit;
}

if (strpos($requestPath, 'deviceStatus/') === 0) {
    $_GET['action'] = 'status';
    require_once 'endpoints/devices.php';
    exit;
}

if (strpos($requestPath, 'device/') === 0) {
    require_once 'endpoints/control.php';
    exit;
}

// Route to appropriate endpoint
switch ($requestPath) {
    case '':
    case 'status':
        require_once 'endpoints/status.php';
        break;

    case 'auth':
        require_once 'endpoints/auth.php';
        break;

    case 'devices':
        require_once 'endpoints/devices.php';
        break;

    case 'control':
        require_once 'endpoints/control.php';
        break;

    default:
        // Check if it starts with known endpoint paths
        if (strpos($requestPath, 'auth/') === 0) {
            require_once 'endpoints/auth.php';
        } elseif (strpos($requestPath, 'devices/') === 0) {
            require_once 'endpoints/devices.php';
        } elseif (strpos($requestPath, 'control/') === 0) {
            require_once 'endpoints/control.php';
        } elseif (strpos($requestPath, 'status/') === 0) {
            require_once 'endpoints/status.php';
        } else {
            // 404 for unknown endpoints
            setCorsHeaders();
            http_response_code(404);
            sendJsonResponse([
                'success' => false,
                'error' => 'Endpoint not found',
                'message' => "Unknown endpoint: /$requestPath",
                'available_endpoints' => [
                    '/status',
                    '/auth',
                    '/devices',
                    '/control',
                    '/data/1.0/dapp/_/visblog/pcomfort-cloud/...',
                    '/data/1.0/apps/...',
                    '/deviceStatus/...',
                    '/device/...'
                ]
            ]);
        }
        break;
}
