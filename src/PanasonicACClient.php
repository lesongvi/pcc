<?php

/**
 * Panasonic Comfort Cloud AC Client
 * 
 * Handles AC device control operations
 */
class PanasonicACClient
{
    private const BASE_URL = 'https://accsmart.panasonic.com';
    private $appVersion;

    private $accessToken;
    private $clientId;

    public function __construct($accessToken = null)
    {
        $this->accessToken = $accessToken;
        $this->appVersion = $this->getLatestAppVersion();
    }

    public function setAccessToken($token)
    {
        $this->accessToken = $token;
    }

    public function setClientId($clientId)
    {
        $this->clientId = $clientId;
    }

    public function login()
    {
        if (!$this->accessToken) {
            throw new Exception('Access token required for AC client');
        }

        // If client ID is already set, just validate it exists
        if ($this->clientId) {
            return $this->clientId;
        }

        // Fallback: get client ID via API call (if not passed from OAuth)
        $response = $this->makeRequest('/auth/v2/login', 'POST', ['language' => 0]);

        if (!isset($response['clientId'])) {
            throw new Exception('Failed to get client ID from AC login');
        }

        $this->clientId = $response['clientId'];
        return $this->clientId;
    }

    public function getGroups()
    {
        $this->ensureLoggedIn();

        $response = $this->makeRequest('/device/group', 'GET');

        if (!isset($response['groupList'])) {
            throw new Exception('Failed to get device groups');
        }

        $groups = [];
        foreach ($response['groupList'] as $group) {
            $devices = [];
            if (isset($group['deviceList'])) {
                foreach ($group['deviceList'] as $device) {
                    $devices[] = [
                        'id' => $device['deviceGuid'],
                        'name' => $device['deviceName'],
                        'deviceGuid' => $device['deviceGuid'],
                        'deviceName' => $device['deviceName'],
                        'deviceType' => $device['deviceType'] ?? '',
                        'permission' => $device['permission'] ?? 0,
                    ];
                }
            }

            $groups[] = [
                'id' => $group['groupId'],
                'name' => $group['groupName'],
                'devices' => $devices
            ];
        }

        return $groups;
    }

    public function getAllDevices()
    {
        $groups = $this->getGroups();
        $allDevices = [];

        foreach ($groups as $group) {
            $allDevices = array_merge($allDevices, $group['devices']);
        }

        return $allDevices;
    }

    public function getDevice($deviceId)
    {
        $this->ensureLoggedIn();

        // URL encode device ID exactly like Python _get_device_status_url()
        // 1. Use urlencode (equivalent to Python's quote_plus)
        $encodedDeviceId = urlencode($deviceId);
        // 2. Replace %2F back to f (case-insensitive, matching Python regex)
        $encodedDeviceId = preg_replace('/(?i)%2f/', 'f', $encodedDeviceId);

        $response = $this->makeRequest("/deviceStatus/$encodedDeviceId", 'GET');
        return $response;
    }

    public function getDeviceStatus($deviceId)
    {
        return $this->getDevice($deviceId);
    }

    public function setDeviceParameters($deviceId, $parameters)
    {
        $this->ensureLoggedIn();

        $data = [
            'deviceGuid' => $deviceId,
            'parameters' => $parameters
        ];

        $response = $this->makeRequest('/deviceStatus/control', 'POST', $data);
        return $response;
    }

    public function turnOn($deviceId, $temperature = 24)
    {
        return $this->setDeviceParameters($deviceId, [
            'operate' => 1,
            'temperatureSet' => $temperature,
            'fanSpeed' => 0,      // Auto
            'fanDirection' => 2,  // Swing
            'ecoMode' => 0       // Off
        ]);
    }

    public function turnOff($deviceId)
    {
        return $this->setDeviceParameters($deviceId, [
            'operate' => 0
        ]);
    }

    public function setTemperature($deviceId, $temperature)
    {
        if ($temperature < 16 || $temperature > 30) {
            throw new Exception('Temperature must be between 16 and 30 degrees');
        }

        return $this->setDeviceParameters($deviceId, [
            'temperatureSet' => $temperature
        ]);
    }

    public function setMode($deviceId, $mode)
    {
        // 0: Auto, 1: Cool, 2: Dry, 3: Heat, 4: Fan
        if ($mode < 0 || $mode > 4) {
            throw new Exception('Mode must be between 0 and 4 (0: Auto, 1: Cool, 2: Dry, 3: Heat, 4: Fan)');
        }

        return $this->setDeviceParameters($deviceId, [
            'operationMode' => $mode
        ]);
    }

    public function setFanSpeed($deviceId, $speed)
    {
        // 0: Auto, 1-5: Speed levels
        if ($speed < 0 || $speed > 5) {
            throw new Exception('Fan speed must be between 0 and 5 (0: Auto, 1-5: Speed levels)');
        }

        return $this->setDeviceParameters($deviceId, [
            'fanSpeed' => $speed
        ]);
    }

    public function getDeviceHistory($deviceId, $date, $dataMode = 0, $timezone = '+00:00')
    {
        $this->ensureLoggedIn();

        $dateString = $date->format('Ymd');

        $params = [
            'deviceGuid' => $deviceId,
            'date' => $dateString,
            'dataMode' => $dataMode,
            'timezone' => $timezone
        ];

        // Use http_build_query to properly encode query parameters
        $url = '/deviceHistoryData?' . http_build_query($params);
        return $this->makeRequest($url, 'GET');
    }

    private function ensureLoggedIn()
    {
        if (!$this->clientId && $this->accessToken) {
            $this->login();
        }

        if (!$this->clientId) {
            throw new Exception('Not logged in to AC service - no client ID available');
        }

        if (!$this->accessToken) {
            throw new Exception('Not logged in to AC service - no access token available');
        }
    }

    private function makeRequest($url, $method = 'GET', $data = null)
    {
        if (!$this->accessToken) {
            throw new Exception('Access token required');
        }

        $fullUrl = self::BASE_URL . $url;

        $ch = curl_init();
        curl_setopt_array($ch, [
            CURLOPT_URL => $fullUrl,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_HEADER => false,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_TIMEOUT => 30,
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_SSL_VERIFYPEER => true,
        ]);

        // Build headers exactly matching Python _get_header_for_api_calls()
        $timestamp = date('Y-m-d H:i:s');
        $headers = [
            'Content-Type: application/json;charset=utf-8',
            'x-app-name: Comfort Cloud',
            'user-agent: G-RAC',
            'x-app-timestamp: ' . $timestamp,
            'x-app-type: 1',
            'x-app-version: ' . $this->appVersion,
            'x-cfc-api-key: ' . $this->generateCFCKey($timestamp),
            'x-client-id: ' . $this->clientId,
            'x-user-authorization-v2: Bearer ' . $this->accessToken,
        ];

        curl_setopt($ch, CURLOPT_HTTPHEADER, $headers);

        // Handle POST data
        if ($data && $method === 'POST') {
            curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($data));
        }

        $response = curl_exec($ch);
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);

        if (curl_error($ch)) {
            $error = curl_error($ch);
            curl_close($ch);
            throw new Exception("cURL Error: $error");
        }

        curl_close($ch);

        if ($httpCode >= 400) {
            throw new Exception("HTTP Error $httpCode: $response");
        }

        $decoded = json_decode($response, true);
        if (json_last_error() !== JSON_ERROR_NONE) {
            throw new Exception('Failed to decode JSON response: ' . json_last_error_msg());
        }

        return $decoded;
    }

    /**
     * Auto-detect latest app version from Play Store
     */
    private function getLatestAppVersion()
    {
        try {
            $ch = curl_init();
            curl_setopt_array($ch, [
                CURLOPT_URL => 'https://play.google.com/store/apps/details?id=com.panasonic.ACCsmart',
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_FOLLOWLOCATION => true,
                CURLOPT_USERAGENT => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36',
                CURLOPT_TIMEOUT => 10,
                CURLOPT_SSL_VERIFYPEER => false
            ]);

            $responseText = curl_exec($ch);
            curl_close($ch);

            if ($responseText && preg_match('/\[\"(\d+\.\d+\.\d+)\"\]/', $responseText, $matches)) {
                return $matches[1];
            }
        } catch (Exception $e) {
            // Fall back to default
        }

        return '1.22.0'; // fallback to default
    }

    /**
     * Generate CFC API Key - same as PanasonicOAuthClient
     */
    private function generateCFCKey($timestamp)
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

        if ($this->accessToken) {
            $components[] = $this->accessToken;
        }

        // Join components and hash
        $input = implode('', $components);
        $hash = hash('sha256', $input);

        // Insert 'cfc' at position 9
        $result = substr($hash, 0, 9) . 'cfc' . substr($hash, 9);

        return $result;
    }
}