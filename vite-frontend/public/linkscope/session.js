'use strict';

// Embedded in the FLYX panel: reuse the panel session token
// (raw token, no Bearer prefix) instead of linkscope's own login.
window.sessionFetch = async (url, options = {}) => {
  const token = localStorage.getItem('token');
  const headers = { ...(options.headers || {}) };
  if (token) headers.Authorization = token;
  const response = await fetch(url, { ...options, headers });
  if (response.status === 401) {
    // Back to the panel home / login instead of linkscope's /login.
    window.top.location.replace('/');
    throw new Error('请重新登录');
  }
  return response;
};

// Sign out of the panel: notify the backend (clears the HttpOnly
// session cookie), drop local session hints, back to the login page.
document.querySelector('#sign-out')?.addEventListener('click', () => {
  const token = localStorage.getItem('token');
  fetch('/api/v1/user/logout', {
    method: 'POST',
    keepalive: true,
    headers: {
      'Content-Type': 'application/json',
      ...(token ? { Authorization: token } : {}),
    },
    body: '{}',
  }).catch(() => undefined);
  for (const key of ['token', 'role_id', 'name', 'admin', 'user_id', 'flyx_demo']) {
    localStorage.removeItem(key);
  }
  window.top.location.replace('/');
});
