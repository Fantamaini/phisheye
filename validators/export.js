const Joi = require('joi');

const exportSchema = Joi.object({
  format: Joi.string().valid('csv', 'json').default('json'),
  from: Joi.date().iso().optional(),
  to: Joi.date().iso().min(Joi.ref('from')).optional(),
  type: Joi.string().valid('url', 'email', 'all').default('all')
});

module.exports = { exportSchema };
