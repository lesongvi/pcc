<?php

/**
 * Devices endpoint
 * Handles device listing and management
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
    $data = getRequestData();

    logDebug('Devices endpoint called', ['method' => $method, 'data' => $data]);

    // Require access token
    $authHeader = $_SERVER['HTTP_AUTHORIZATION'] ?? '';
    if (strpos($authHeader, 'Bearer ') !== 0) {
        sendErrorResponse('Authorization header required', 401);
    }

    $accessToken = substr($authHeader, 7);

    $controller = new PanasonicController();
    $controller->setTokens($accessToken);

    if ($method === 'GET') {
        $action = $data['action'] ?? 'list';

        if ($action === 'list') {
            // Get all devices
            $devices = $controller->getDevices();

            sendJsonResponse([
                'success' => true,
                'message' => 'Devices retrieved successfully',
                'data' => $devices
            ]);
        } elseif ($action === 'groups') {
            // Get device groups
            $groups = $controller->getGroups();

            sendJsonResponse([
                'success' => true,
                'message' => 'Groups retrieved successfully',
                'data' => $groups
            ]);
        } elseif ($action === 'status') {
            // Get device status
            validateRequired($data, ['device_id']);

            $status = $controller->getDeviceStatus($data['device_id']);

            sendJsonResponse([
                'success' => true,
                'message' => 'Device status retrieved successfully',
                'data' => $status
            ]);
        } elseif ($action === 'history') {
            // Get device history
            validateRequired($data, ['device_id', 'date']);

            $history = $controller->getDeviceHistory(
                $data['date'],
                $data['device_id'],
                $data['data_mode'] ?? 0,
                $data['timezone'] ?? '+00:00'
            );

            sendJsonResponse([
                'success' => true,
                'message' => 'Device history retrieved successfully',
                'data' => $history
            ]);
        } else {
            sendErrorResponse('Invalid action');
        }
    } else {
        sendErrorResponse('Method not allowed', 405);
    }
} catch (Exception $e) {
    logDebug('Devices endpoint error', ['error' => $e->getMessage()]);
    sendErrorResponse($e->getMessage(), 500);
}
