'use strict';

class ValidationError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ValidationError';
  }
}

const CONTROL_CHARS = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/;

function rawString(obj, field) {
  if (!obj || typeof obj !== 'object') return '';
  const val = obj[field];
  if (val === undefined || val === null) return '';
  if (typeof val !== 'string') throw new ValidationError(`Invalid ${field}`);
  return val;
}

function searchTerm(query) {
  const s = rawString(query, 'q').trim();
  if (s.length > 100 || CONTROL_CHARS.test(s)) {
    throw new ValidationError('Invalid search query');
  }
  return s;
}

function text(body, field, maxLen, required = true) {
  const s = rawString(body, field).trim();
  if (!s) {
    if (required) throw new ValidationError(`${field} is required`);
    return null;
  }
  if (s.length > maxLen) {
    throw new ValidationError(`${field} must be at most ${maxLen} characters`);
  }
  if (CONTROL_CHARS.test(s)) {
    throw new ValidationError(`Invalid characters in ${field}`);
  }
  return s;
}

function dateValue(body, field) {
  const s = rawString(body, field).trim();
  if (!s) return null;
  if (!/^\d{4}-\d{2}-\d{2}$/.test(s)) {
    throw new ValidationError(`Invalid ${field} (expected YYYY-MM-DD)`);
  }
  const [y, m, d] = s.split('-').map(Number);
  const dt = new Date(Date.UTC(y, m - 1, d));
  if (dt.getUTCFullYear() !== y || dt.getUTCMonth() !== m - 1 || dt.getUTCDate() !== d) {
    throw new ValidationError(`Invalid calendar date for ${field}`);
  }
  return s;
}

function email(body) {
  const s = rawString(body, 'email').trim();
  if (!s) return null;
  if (s.length > 120 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s)) {
    throw new ValidationError('Invalid email address');
  }
  return s;
}

function phone(body) {
  const s = rawString(body, 'phone').trim();
  if (!s) return null;
  if (s.length > 20 || !/^[0-9+\-().\s]{6,20}$/.test(s)) {
    throw new ValidationError('Invalid phone number');
  }
  return s;
}

function studentCode(body) {
  const s = rawString(body, 'student_code').trim();
  if (!/^[A-Z0-9]{4,16}$/.test(s)) {
    throw new ValidationError('Invalid student code (4-16 uppercase letters/digits)');
  }
  return s;
}

function username(body) {
  const s = rawString(body, 'username').trim();
  if (!/^[a-z0-9._-]{3,32}$/.test(s)) {
    throw new ValidationError('Invalid username (3-32 lowercase letters, digits, ., _, -)');
  }
  return s;
}

function password(body) {
  const s = rawString(body, 'password');
  if (s.length < 10 || s.length > 128) {
    throw new ValidationError('Password must be between 10 and 128 characters');
  }
  return s;
}

function intId(raw, field = 'id') {
  const s = typeof raw === 'number' ? String(raw) : (typeof raw === 'string' ? raw.trim() : '');
  if (!/^[1-9]\d{0,8}$/.test(s)) {
    throw new ValidationError(`Invalid ${field}`);
  }
  return Number(s);
}

function score(body) {
  const s = rawString(body, 'score').trim();
  if (!/^(?:10(?:\.0{1,2})?|[0-9](?:\.[0-9]{1,2})?)$/.test(s)) {
    throw new ValidationError('Score must be a number between 0 and 10 with at most 2 decimal places');
  }
  return Number(s);
}

module.exports = {
  ValidationError,
  searchTerm,
  text,
  dateValue,
  email,
  phone,
  studentCode,
  username,
  password,
  intId,
  score,
};
