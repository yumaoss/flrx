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

// Sign-out is handled by the panel; this button just returns home.
document.querySelector('#sign-out')?.addEventListener('click', () => {
  window.top.location.replace('/');
});
