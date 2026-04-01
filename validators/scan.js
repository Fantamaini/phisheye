const Joi = require('joi');

const urlScan = Joi.object({
  url: Joi.string().uri({ scheme: ['http', 'https', 'data', 'javascript'] }).max(2048).required()
});

const emailScan = Joi.object({
  content: Joi.string().min(5).max(50000).required()
});

const pagination = Joi.object({
  page: Joi.number().integer().min(1).default(1),
  limit: Joi.number().integer().min(1).max(100).default(50)
});

module.exports = { urlScan, emailScan, pagination };
