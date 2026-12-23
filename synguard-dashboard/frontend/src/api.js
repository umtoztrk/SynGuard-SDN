// Single place that knows the backend address and how to authenticate with it.
export const API_URL = import.meta.env.VITE_API_URL || 'http://localhost:3001';

const SESSION_KEYS = ['token', 'username', 'role', 'user_id'];

export const getToken = () => localStorage.getItem('token');

export const saveToken = (token) => localStorage.setItem('token', token);

export function saveSession({ token, username, role }) {
  saveToken(token);
  localStorage.setItem('username', username);
  localStorage.setItem('role', role);
}

export function clearSession() {
  SESSION_KEYS.forEach((key) => localStorage.removeItem(key));
}

// The server no longer accepts this token (expired, invalid or account deleted).
// All tabs share one session. If another tab has logged in again since, keep that
// session and reload with it instead of logging the other tab out.
export function endSession(rejectedToken) {
  if (getToken() === rejectedToken) clearSession();
  window.location.assign(getToken() ? '/' : '/login');
}

// fetch() with the JWT attached. Use it for every endpoint except login.
export async function apiFetch(path, { headers, ...options } = {}) {
  const token = getToken();
  const res = await fetch(`${API_URL}${path}`, {
    ...options,
    headers: {
      ...(options.body && { 'Content-Type': 'application/json' }),
      ...headers,
      Authorization: `Bearer ${token}`,
    },
  });
  if (res.status === 401) endSession(token);
  return res;
}

// This browser forgets the token at once, whatever the server does. Resolves to false if the server
// did not confirm the logout: a copy of the token may then still work until it expires.
export async function logout() {
  const token = getToken();
  clearSession();
  return revoke(token);
}

export async function revoke(token) {
  try {
    const res = await fetch(`${API_URL}/api/logout`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}` },
      signal: AbortSignal.timeout(5000),
    });
    return res.ok || res.status === 401; // 401: it had ended already
  } catch {
    return false;
  }
}
