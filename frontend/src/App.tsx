
import React from 'react';
import { BrowserRouter as Router, Routes, Route, Link } from 'react-router-dom';
import Dashboard from './pages/Dashboard';
import DeviceList from './components/DeviceList';
import EvidenceTable from './components/EvidenceTable';
import './App.css';

function App() {
  return (
    <Router>
      <div className="App">
        <nav style={{ padding: '20px', backgroundColor: '#1976d2', color: 'white' }}>
          <Link to="/" style={{ color: 'white', marginRight: '20px' }}>Dashboard</Link>
          <Link to="/devices" style={{ color: 'white', marginRight: '20px' }}>Devices</Link>
          <Link to="/evidence" style={{ color: 'white' }}>Evidence</Link>
        </nav>
        
        <div style={{ padding: '20px' }}>
          <Routes>
            <Route path="/" element={<Dashboard />} />
            <Route path="/devices" element={<DeviceList />} />
            <Route path="/evidence" element={<EvidenceTable />} />
          </Routes>
        </div>
      </div>
    </Router>
  );
}

export default App;
