const Joi = require('joi');

const addDomainSchema = Joi.object({
  domain: Joi.string()
    .max(2048)
    .required()
    .custom((value, helpers) => {
      let domain = value.trim().toLowerCase();

      // If it looks like a URL, extract the hostname
      if (domain.includes('://') || domain.startsWith('www.')) {
        try {
          if (!domain.includes('://')) domain = 'https://' + domain;
          domain = new URL(domain).hostname;
        } catch {
          return helpers.error('any.invalid');
        }
      }

      // Remove trailing dot and validate
      domain = domain.replace(/\.$/, '');
      if (!/^[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?)+$/.test(domain)) {
        return helpers.error('any.invalid');
      }

      return domain;
    })
    .messages({
      'any.invalid': 'Please provide a valid domain or URL (e.g. example.com).',
      'string.max': 'Input is too long.'
    })
});

module.exports = { addDomainSchema };
