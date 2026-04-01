const Joi = require('joi');

const createScheduleSchema = Joi.object({
  name: Joi.string().min(1).max(100).required(),
  urls: Joi.array()
    .items(Joi.string().uri({ scheme: ['http', 'https'] }))
    .min(1)
    .max(10)
    .required()
    .messages({ 'array.max': 'Maximum 10 URLs per schedule.' }),
  frequency: Joi.string().valid('daily', 'weekly', 'monthly').required()
});

const updateScheduleSchema = Joi.object({
  name: Joi.string().min(1).max(100),
  urls: Joi.array()
    .items(Joi.string().uri({ scheme: ['http', 'https'] }))
    .min(1)
    .max(10),
  frequency: Joi.string().valid('daily', 'weekly', 'monthly'),
  is_active: Joi.boolean()
}).min(1);

module.exports = { createScheduleSchema, updateScheduleSchema };
