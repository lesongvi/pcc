<?php
require_once __DIR__ . '/../common.php';
require_once __DIR__ . '/../src/PanasonicOAuthClient.php';

// Set CORS headers
setCorsHeaders();

// Handle OPTIONS request
if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    exit(0);
}

// Only allow GET requests
if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
    sendErrorResponse('Method not allowed', 405);
}

try {
    // Get client ID from path parameter
    $clientId = $_GET['clientId'] ?? null;

    if (!$clientId) {
        sendErrorResponse('Client ID is required', 400);
    }

    $oauth = new PanasonicOAuthClient();
    $result = $oauth->getAuthConfig($clientId);

    if (!$result['success']) {
        sendErrorResponse($result['error'], 500);
    }

    sendJsonResponse($result['config']);
} catch (Exception $e) {
    sendErrorResponse('Failed to get auth config: ' . $e->getMessage(), 500);
}
