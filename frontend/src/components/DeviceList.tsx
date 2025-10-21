import React, { useEffect, useState } from 'react';

const DeviceList = () => {
  const [devices, setDevices] = useState<any[]>([]);

  useEffect(() => {
    fetch('http://localhost:8000/api/v1/devices')
      .then(res => res.json())
      .then(data => setDevices(data.devices || []))
      .catch(err => console.error(err));
  }, []);

  return (
    <div>
      <h1>Enrolled Devices</h1>
      {devices.length === 0 ? (
        <p>No devices enrolled yet. Install osquery on Windows machines.</p>
      ) : (
        <table style={{ width: '100%', borderCollapse: 'collapse' }}>
          <thead>
            <tr>
              <th>Hostname</th>
              <th>Status</th>
              <th>Last Seen</th>
            </tr>
          </thead>
          <tbody>
            {devices.map(device => (
              <tr key={device.id}>
                <td>{device.hostname}</td>
                <td>{device.status}</td>
                <td>{device.last_seen}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
};

export default DeviceList;
