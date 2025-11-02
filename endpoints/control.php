<?php

/**
 * Control endpoint
 * Handles device control operations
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

    logDebug('Control endpoint called', ['method' => $method, 'data' => $data]);

    // Require access token
    $authHeader = $_SERVER['HTTP_AUTHORIZATION'] ?? '';
    if (strpos($authHeader, 'Bearer ') !== 0) {
        sendErrorResponse('Authorization header required', 401);
    }

    $accessToken = substr($authHeader, 7);

    $controller = new PanasonicController();
    $controller->setTokens($accessToken);

    if ($method === 'POST') {
        $action = $data['action'] ?? '';

        if ($action === 'set_device') {
            // Set the active device for subsequent operations
            validateRequired($data, ['device_id']);

            $controller->setDevice($data['device_id']);

            sendJsonResponse([
                'success' => true,
                'message' => 'Device set successfully',
                'data' => ['device_id' => $data['device_id']]
            ]);
        } elseif ($action === 'turn_on') {
            // Turn device on
            validateRequired($data, ['device_id']);

            $controller->setDevice($data['device_id']);
            $result = $controller->turnOn();

            sendJsonResponse([
                'success' => true,
                'message' => 'Device turned on successfully',
                'data' => $result
            ]);
        } elseif ($action === 'turn_off') {
            // Turn device off
            validateRequired($data, ['device_id']);

            $controller->setDevice($data['device_id']);
            $result = $controller->turnOff();

            sendJsonResponse([
                'success' => true,
                'message' => 'Device turned off successfully',
                'data' => $result
            ]);
        } elseif ($action === 'set_temperature') {
            // Set temperature
            validateRequired($data, ['device_id', 'temperature']);

            $controller->setDevice($data['device_id']);
            $result = $controller->setTemperature($data['temperature']);

            sendJsonResponse([
                'success' => true,
                'message' => 'Temperature set successfully',
                'data' => $result
            ]);
        } elseif ($action === 'set_mode') {
            // Set operation mode
            validateRequired($data, ['device_id', 'mode']);

            $controller->setDevice($data['device_id']);
            $result = $controller->setMode($data['mode']);

            sendJsonResponse([
                'success' => true,
                'message' => 'Mode set successfully',
                'data' => $result
            ]);
        } elseif ($action === 'set_fan_speed') {
            // Set fan speed
            validateRequired($data, ['device_id', 'fan_speed']);

            $controller->setDevice($data['device_id']);
            $result = $controller->setFanSpeed($data['fan_speed']);

            sendJsonResponse([
                'success' => true,
                'message' => 'Fan speed set successfully',
                'data' => $result
            ]);
        } elseif ($action === 'set_fan_direction') {
            // Set fan direction
            validateRequired($data, ['device_id', 'horizontal', 'vertical']);

            $controller->setDevice($data['device_id']);
            $result = $controller->setFanDirection($data['horizontal'], $data['vertical']);

            sendJsonResponse([
                'success' => true,
                'message' => 'Fan direction set successfully',
                'data' => $result
            ]);
        } elseif ($action === 'set_parameters') {
            // Set multiple parameters at once
            validateRequired($data, ['device_id', 'parameters']);

            $controller->setDevice($data['device_id']);
            $result = $controller->setParameters($data['parameters']);

            sendJsonResponse([
                'success' => true,
                'message' => 'Parameters set successfully',
                'data' => $result
            ]);
        } else {
            sendErrorResponse('Invalid action');
        }
    } else {
        sendErrorResponse('Method not allowed', 405);
    }
} catch (Exception $e) {
    logDebug('Control endpoint error', ['error' => $e->getMessage()]);
    sendErrorResponse($e->getMessage(), 500);
}
