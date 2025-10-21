import React, { useEffect, useState } from 'react';

const Dashboard = () => {
  const [health, setHealth] = useState<any>(null);

  useEffect(() => {
    fetch('http://localhost:8000/health')
      .then(res => res.json())
      .then(data => setHealth(data))
      .catch(err => console.error(err));
  }, []);

  return (
    <div>
      <h1>MarHix GRC Dashboard</h1>
      <h2>System Status</h2>
      {health ? (
        <div>
          <p>Backend: {health.status}</p>
          <p>Database: {health.services?.database}</p>
          <p>Fleet: {health.services?.fleet}</p>
        </div>
      ) : (
        <p>Loading...</p>
      )}
    </div>
  );
};

export default Dashboard;
