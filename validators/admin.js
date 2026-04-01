const Joi = require('joi');

const createUser = Joi.object({
  username: Joi.string().alphanum().min(3).max(30).required(),
  email: Joi.string().email().required(),
  password: Joi.string().min(8).max(128).required(),
  role: Joi.string().valid('user', 'admin').default('user')
});

const updateUser = Joi.object({
  username: Joi.string().alphanum().min(3).max(30).optional(),
  email: Joi.string().email().optional(),
  role: Joi.string().valid('user', 'admin').optional(),
  is_premium: Joi.boolean().optional(),
  password: Joi.string().min(8).max(128).optional()
}).min(1);

const pagination = Joi.object({
  page: Joi.number().integer().min(1).default(1),
  limit: Joi.number().integer().min(1).max(100).default(20)
});

const auditQuery = Joi.object({
  page: Joi.number().integer().min(1).default(1),
  limit: Joi.number().integer().min(1).max(100).default(50),
  userId: Joi.number().integer().positive().optional(),
  action: Joi.string().max(64).optional()
});

module.exports = { createUser, updateUser, pagination, auditQuery };
