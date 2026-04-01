const express = require('express');
const app = express();
const reviewRoutes = require('./routes/review');
app.use('/review', reviewRoutes);

module.exports = app;