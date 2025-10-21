import React, { useEffect, useState } from 'react';

const EvidenceTable = () => {
  const [evidence, setEvidence] = useState<any[]>([]);

  useEffect(() => {
    fetch('http://localhost:8000/api/v1/evidence')
      .then(res => res.json())
      .then(data => setEvidence(data.evidence || []))
      .catch(err => console.error(err));
  }, []);

  const handleExport = async () => {
    try {
      const response = await fetch('http://localhost:8000/api/v1/evidence/export');
      const data = await response.json();
      
      // Create CSV blob and download
      const blob = new Blob([data.csv_data], { type: 'text/csv' });
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `evidence_${new Date().toISOString().split('T')[0]}.csv`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      window.URL.revokeObjectURL(url);
      
      alert(`Exported ${data.row_count} rows to CSV`);
    } catch (error) {
      console.error('Export failed:', error);
      alert('Failed to export CSV');
    }
  };

  return (
    <div>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <h1>Evidence Collection</h1>
        <button 
          onClick={handleExport}
          style={{
            padding: '10px 20px',
            backgroundColor: '#1976d2',
            color: 'white',
            border: 'none',
            borderRadius: '4px',
            cursor: 'pointer'
          }}
        >
          Export CSV
        </button>
      </div>
      
      {evidence.length === 0 ? (
        <p>No evidence collected yet. Waiting for osquery data...</p>
      ) : (
        <table style={{ width: '100%', borderCollapse: 'collapse' }}>
          <thead>
            <tr>
              <th>Query Name</th>
              <th>Device</th>
              <th>Collected At</th>
            </tr>
          </thead>
          <tbody>
            {evidence.map(item => (
              <tr key={item.id}>
                <td>{item.query_name}</td>
                <td>{item.hostname}</td>
                <td>{item.collected_at}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
};

export default EvidenceTable;
