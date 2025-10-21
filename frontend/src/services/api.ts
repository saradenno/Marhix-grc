// src/services/api.ts
import axios from 'axios';

// Base URL for your FastAPI backend
const API_BASE_URL = 'http://localhost:8000';

// Create axios instance with default config
const apiClient = axios.create({
  baseURL: API_BASE_URL,
  headers: {
    'Content-Type': 'application/json',
  },
  timeout: 10000,
});

// Add response interceptor for error handling
apiClient.interceptors.response.use(
  (response) => response,
  (error) => {
    console.error('API Error:', error.response?.data || error.message);
    throw error;
  }
);

// Device types
export interface Device {
  id: string;
  hostname: string;
  os_version?: string;
  ip_address?: string;
  status: 'online' | 'offline' | 'pending' | 'error';
  last_seen: string;
  created_at: string;
}

// Evidence types
export interface Evidence {
  id: string;
  device_id: string;
  hostname?: string;
  query_name: string;
  raw_data: any;
  collected_at: string;
}

// Health check response
export interface HealthStatus {
  status: string;
  timestamp: string;
  services: {
    database: string;
    fleet: string;
  };
}

// API Service class
class ApiService {
  // Health check
  async getHealth(): Promise<HealthStatus> {
    const response = await apiClient.get<HealthStatus>('/health');
    return response.data;
  }

  // Devices
  async getDevices(): Promise<{ devices: Device[]; count: number }> {
    const response = await apiClient.get('/api/v1/devices');
    return response.data;
  }

  async getDevice(deviceId: string): Promise<{ device: Device; recent_evidence: Evidence[] }> {
    const response = await apiClient.get(`/api/v1/devices/${deviceId}`);
    return response.data;
  }

  // Evidence
  async getEvidence(limit: number = 100, deviceId?: string): Promise<{ evidence: Evidence[]; count: number }> {
    const params = new URLSearchParams();
    params.append('limit', limit.toString());
    if (deviceId) {
      params.append('device_id', deviceId);
    }
    const response = await apiClient.get(`/api/v1/evidence?${params.toString()}`);
    return response.data;
  }

  async exportEvidence(): Promise<{ csv_data: string; row_count: number }> {
    const response = await apiClient.get('/api/v1/evidence/export');
    return response.data;
  }

  // Fleet
  async testFleetConnection(): Promise<any> {
    const response = await apiClient.get('/api/v1/fleet/test');
    return response.data;
  }
}

// Export singleton instance
const apiService = new ApiService();
export default apiService;
