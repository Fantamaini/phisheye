const Joi = require('joi');

const register = Joi.object({
  username: Joi.string().alphanum().min(3).max(30).required(),
  email: Joi.string().email().required(),
  password: Joi.string().min(8).max(128).required()
});

const login = Joi.object({
  email: Joi.string().email().required(),
  password: Joi.string().required(),
  totpCode: Joi.string().length(6).pattern(/^\d+$/).optional()
});

const forgotPassword = Joi.object({
  email: Joi.string().email().required()
});

const resetPassword = Joi.object({
  token: Joi.string().hex().length(64).required(),
  password: Joi.string().min(8).max(128).required()
});

const totpVerify = Joi.object({
  code: Joi.string().length(6).pattern(/^\d+$/).required()
});

module.exports = { register, login, forgotPassword, resetPassword, totpVerify };
