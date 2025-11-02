<?php

/**
 * Complete Panasonic Comfort Cloud Controller
 * 
 * High-level interface for authentication and device control
 */
class PanasonicController
{
    private $oauthClient;
    private $acClient;
    private $accessToken;
    private $refreshToken;
    private $currentDevice;

    public function __construct()
    {
        $this->oauthClient = new PanasonicOAuthClient();
        $this->acClient = new PanasonicACClient();
    }

    /**
     * Authenticate with username and password
     */
    public function authenticate($username, $password)
    {
        $tokens = $this->oauthClient->authenticate($username, $password);

        $this->accessToken = $tokens['access_token'];
        $this->refreshToken = $tokens['refresh_token'];

        // Initialize AC client with token and client ID
        $this->acClient->setAccessToken($this->accessToken);

        // Set client ID if available from OAuth, otherwise let AC client get it
        if (isset($tokens['client_id']) && $tokens['client_id']) {
            $this->acClient->setClientId($tokens['client_id']);
        } else {
            // Fallback: let AC client get the client ID via API call
            $this->acClient->login();
        }

        return $tokens;
    }

    /**
     * Refresh authentication token
     */
    public function refreshAuthentication()
    {
        if (!$this->refreshToken) {
            throw new Exception('No refresh token available');
        }

        $tokens = $this->oauthClient->refreshToken($this->refreshToken);

        $this->accessToken = $tokens['access_token'];
        $this->refreshToken = $tokens['refresh_token'];

        // Update AC client with new token
        $this->acClient->setAccessToken($this->accessToken);

        return $tokens;
    }

    /**
     * Get all available devices
     */
    public function getDevices()
    {
        $this->ensureAuthenticated();
        return $this->acClient->getAllDevices();
    }

    /**
     * Get device groups
     */
    public function getGroups()
    {
        $this->ensureAuthenticated();
        return $this->acClient->getGroups();
    }

    /**
     * Set current device by ID
     */
    public function setDevice($deviceId)
    {
        $this->ensureAuthenticated();

        $devices = $this->getDevices();
        $device = null;

        foreach ($devices as $d) {
            if ($d['id'] === $deviceId || $d['deviceGuid'] === $deviceId) {
                $device = $d;
                break;
            }
        }

        if (!$device) {
            throw new Exception("Device with ID '$deviceId' not found");
        }

        $this->currentDevice = $device;
        return $device;
    }

    /**
     * Set current device by name (partial match)
     */
    public function setDeviceByName($deviceName)
    {
        $this->ensureAuthenticated();

        $devices = $this->getDevices();
        $device = null;

        foreach ($devices as $d) {
            if (stripos($d['name'], $deviceName) !== false || stripos($d['deviceName'], $deviceName) !== false) {
                $device = $d;
                break;
            }
        }

        if (!$device) {
            throw new Exception("Device with name containing '$deviceName' not found");
        }

        $this->currentDevice = $device;
        return $device;
    }

    /**
     * Get current device info
     */
    public function getCurrentDevice()
    {
        return $this->currentDevice;
    }

    /**
     * Get device status
     */
    public function getDeviceStatus($deviceId = null)
    {
        $this->ensureAuthenticated();
        $deviceId = $deviceId ?: $this->getCurrentDeviceId();

        return $this->acClient->getDeviceStatus($deviceId);
    }

    /**
     * Turn device on
     */
    public function turnOn($deviceId = null, $temperature = 24)
    {
        $this->ensureAuthenticated();
        $deviceId = $deviceId ?: $this->getCurrentDeviceId();

        return $this->acClient->turnOn($deviceId, $temperature);
    }

    /**
     * Turn device off
     */
    public function turnOff($deviceId = null)
    {
        $this->ensureAuthenticated();
        $deviceId = $deviceId ?: $this->getCurrentDeviceId();

        return $this->acClient->turnOff($deviceId);
    }

    /**
     * Set temperature
     */
    public function setTemperature($temperature, $deviceId = null)
    {
        $this->ensureAuthenticated();
        $deviceId = $deviceId ?: $this->getCurrentDeviceId();

        return $this->acClient->setTemperature($deviceId, $temperature);
    }

    /**
     * Set operation mode
     */
    public function setMode($mode, $deviceId = null)
    {
        $this->ensureAuthenticated();
        $deviceId = $deviceId ?: $this->getCurrentDeviceId();

        return $this->acClient->setMode($deviceId, $mode);
    }

    /**
     * Set fan speed
     */
    public function setFanSpeed($speed, $deviceId = null)
    {
        $this->ensureAuthenticated();
        $deviceId = $deviceId ?: $this->getCurrentDeviceId();

        return $this->acClient->setFanSpeed($deviceId, $speed);
    }

    /**
     * Set fan direction
     */
    public function setFanDirection($horizontal, $vertical, $deviceId = null)
    {
        $this->ensureAuthenticated();
        $deviceId = $deviceId ?: $this->getCurrentDeviceId();

        $parameters = [
            'fanDirectionHorizontal' => $horizontal,
            'fanDirectionVertical' => $vertical
        ];

        return $this->acClient->setDeviceParameters($deviceId, $parameters);
    }

    /**
     * Set custom parameters
     */
    public function setParameters($parameters, $deviceId = null)
    {
        $this->ensureAuthenticated();
        $deviceId = $deviceId ?: $this->getCurrentDeviceId();

        return $this->acClient->setDeviceParameters($deviceId, $parameters);
    }

    /**
     * Get device history
     */
    public function getDeviceHistory($date, $deviceId = null, $dataMode = 0, $timezone = '+00:00')
    {
        $this->ensureAuthenticated();
        $deviceId = $deviceId ?: $this->getCurrentDeviceId();

        if (is_string($date)) {
            $date = new DateTime($date);
        }

        return $this->acClient->getDeviceHistory($deviceId, $date, $dataMode, $timezone);
    }

    /**
     * Check if authenticated
     */
    public function isAuthenticated()
    {
        return !empty($this->accessToken);
    }

    /**
     * Get access token
     */
    public function getAccessToken()
    {
        return $this->accessToken;
    }

    /**
     * Get refresh token
     */
    public function getRefreshToken()
    {
        return $this->refreshToken;
    }

    /**
     * Set tokens (for resuming session)
     */
    public function setTokens($accessToken, $refreshToken = null)
    {
        $this->accessToken = $accessToken;
        $this->refreshToken = $refreshToken;

        if ($accessToken) {
            $this->acClient->setAccessToken($accessToken);
        }
    }

    private function ensureAuthenticated()
    {
        if (!$this->accessToken) {
            throw new Exception('Not authenticated. Call authenticate() first.');
        }
    }

    private function getCurrentDeviceId()
    {
        if (!$this->currentDevice) {
            throw new Exception('No device selected. Call setDevice() or setDeviceByName() first.');
        }

        return $this->currentDevice['id'] ?? $this->currentDevice['deviceGuid'];
    }
}
