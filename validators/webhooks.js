const Joi = require('joi');

const createWebhookSchema = Joi.object({
  url: Joi.string().uri({ scheme: ['https'] }).max(2048).required()
    .messages({ 'string.uri': 'Webhook URL must be a valid HTTPS URL.' }),
  events: Joi.array()
    .items(Joi.string().valid('scan.complete', 'scan.phishing', 'alert.new', 'bulk.complete', '*'))
    .min(1)
    .required()
    .messages({ 'array.min': 'At least one event type is required.' })
});

const updateWebhookSchema = Joi.object({
  url: Joi.string().uri({ scheme: ['https'] }).max(2048),
  events: Joi.array()
    .items(Joi.string().valid('scan.complete', 'scan.phishing', 'alert.new', 'bulk.complete', '*'))
    .min(1),
  is_active: Joi.boolean()
}).min(1);

module.exports = { createWebhookSchema, updateWebhookSchema };
