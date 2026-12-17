// Single place that knows the backend address and how to authenticate with it.
export const API_URL = import.meta.env.VITE_API_URL || 'http://localhost:3001';

const SESSION_KEYS = ['token', 'username', 'role', 'user_id'];

export const getToken = () => localStorage.getItem('token');

export function saveSession({ token, username, role }) {
  localStorage.setItem('token', token);
  localStorage.setItem('username', username);
  localStorage.setItem('role', role);
}

export function clearSession() {
  SESSION_KEYS.forEach((key) => localStorage.removeItem(key));
}

// The server no longer accepts our token (expired, invalid or account deleted).
export function endSession() {
  clearSession();
  window.location.assign('/login');
}

// fetch() with the JWT attached. Use it for every endpoint except login.
export async function apiFetch(path, { headers, ...options } = {}) {
  const res = await fetch(`${API_URL}${path}`, {
    ...options,
    headers: {
      ...(options.body && { 'Content-Type': 'application/json' }),
      ...headers,
      Authorization: `Bearer ${getToken()}`,
    },
  });
  if (res.status === 401) endSession();
  return res;
}
