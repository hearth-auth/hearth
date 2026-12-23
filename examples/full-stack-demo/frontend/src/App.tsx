import { useEffect, useState } from "react";
import { BrowserRouter, Routes, Route, Navigate } from "react-router-dom";
import { hearthAuth } from "./main.js";
import Login from "./pages/Login.js";
import Callback from "./pages/Callback.js";
import Dashboard from "./pages/Dashboard.js";
import Notes from "./pages/Notes.js";
import Admin from "./pages/Admin.js";
import ProtectedRoute from "./components/ProtectedRoute.js";

export default function App() {
  // Restore the session from the stored refresh token on page load.
  const [restoring, setRestoring] = useState(() => {
    return hearthAuth.getRefreshToken() !== null && !hearthAuth.isAuthenticated();
  });

  useEffect(() => {
    if (!restoring) return;
    hearthAuth
      .refreshAccessToken()
      // The SDK drops a refused token itself; after any other failure the
      // session is still good, and the next reload tries again.
      .catch(() => {})
      .finally(() => setRestoring(false));
  }, [restoring]);

  if (restoring) {
    return (
      <div className="loading-screen">
        <span className="spinner" />
        <p>Restoring session…</p>
      </div>
    );
  }

  return (
    <BrowserRouter>
      <Routes>
        {/* Public */}
        <Route path="/" element={<Login />} />
        <Route path="/callback" element={<Callback />} />

        {/* Protected */}
        <Route element={<ProtectedRoute />}>
          <Route path="/dashboard" element={<Dashboard />} />
          <Route path="/notes" element={<Notes />} />
          <Route path="/admin" element={<Admin />} />
        </Route>

        {/* Fallback */}
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </BrowserRouter>
  );
}
