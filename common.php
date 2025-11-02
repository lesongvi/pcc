<?php

/**
 * Common functions and autoloader for all endpoints
 */
// ini_set('display_errors', '1');
// ini_set('display_startup_errors', '1');
// error_reporting(E_ALL);
// Simple autoloader
spl_autoload_register(function ($className) {
    $file = __DIR__ . '/src/' . $className . '.php';
    if (file_exists($file)) {
        require_once $file;
    }
});

/**
 * Set CORS headers
 */
function setCorsHeaders()
{
    $allowedOrigins = [
        'http://localhost:4200',
        'https://localhost:4200',
        'https://blog.lsv.vn',
        'http://blog.lsv.vn',
        'https://dl.truckers.vn',
        'http://dl.truckers.vn'
    ];

    $origin = $_SERVER['HTTP_ORIGIN'] ?? '';

    if (in_array($origin, $allowedOrigins)) {
        header('Access-Control-Allow-Origin: ' . $origin);
    } else {
        // Fallback to wildcard for other origins (remove this if you want strict control)
        header('Access-Control-Allow-Origin: *');
    }

    header('Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS');
    header('Access-Control-Allow-Headers: Content-Type, Authorization, X-Requested-With');
    header('Access-Control-Allow-Credentials: true');
    header('Access-Control-Max-Age: 86400');
}

/**
 * Handle preflight OPTIONS request
 */
function handleOptions()
{
    setCorsHeaders();
    http_response_code(200);
    exit();
}

/**
 * Send JSON response
 */
function sendJsonResponse($data, $statusCode = 200)
{
    setCorsHeaders();
    http_response_code($statusCode);
    header('Content-Type: application/json');
    echo json_encode($data, JSON_PRETTY_PRINT);
    exit();
}

/**
 * Send error response
 */
function sendErrorResponse($message, $statusCode = 400, $code = null)
{
    sendJsonResponse([
        'error' => true,
        'message' => $message,
        'code' => $code
    ], $statusCode);
}

/**
 * Get JSON input data
 */
function getJsonInput()
{
    $input = file_get_contents('php://input');
    if (empty($input)) {
        return [];
    }

    $data = json_decode($input, true);
    if (json_last_error() !== JSON_ERROR_NONE) {
        sendErrorResponse('Invalid JSON input: ' . json_last_error_msg());
    }

    return $data;
}

/**
 * Get request data (POST or GET)
 */
function getRequestData()
{
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        $contentType = $_SERVER['CONTENT_TYPE'] ?? '';
        if (strpos($contentType, 'application/json') !== false) {
            return getJsonInput();
        } else {
            return $_POST;
        }
    }
    return $_GET;
}

/**
 * Validate required fields
 */
function validateRequired($data, $fields)
{
    $missing = [];
    foreach ($fields as $field) {
        if (!isset($data[$field]) || empty($data[$field])) {
            $missing[] = $field;
        }
    }

    if (!empty($missing)) {
        sendErrorResponse('Missing required fields: ' . implode(', ', $missing));
    }
}

/**
 * Extract API path from request URI
 */
function extractApiPath($prefix)
{
    $requestUri = $_SERVER['REQUEST_URI'] ?? '';
    $pathInfo = $_SERVER['PATH_INFO'] ?? '';

    // Try PATH_INFO first (from .htaccess rewrite)
    if (!empty($pathInfo)) {
        return ltrim($pathInfo, '/');
    }

    // Fallback to extracting from REQUEST_URI
    $path = parse_url($requestUri, PHP_URL_PATH);
    if (strpos($path, $prefix) === 0) {
        $apiPath = substr($path, strlen($prefix));
        return ltrim($apiPath, '/');
    }

    return '';
}

/**
 * Log debug information
 */
function logDebug($message, $data = null)
{
    $logEntry = [
        'timestamp' => date('Y-m-d H:i:s'),
        'message' => $message,
        'data' => $data
    ];

    file_put_contents('/tmp/panasonic_api_debug.log', json_encode($logEntry) . "\n", FILE_APPEND | LOCK_EX);
}