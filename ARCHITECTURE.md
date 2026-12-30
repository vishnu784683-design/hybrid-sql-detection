# Architecture

```text
Browser
  |
  v
Flask Application
  |
  +--> Authentication & Admin Routes
  +--> Dataset Management
  +--> Training Pipelines
  +--> Prediction Service
  +--> Security Middleware
  +--> Dashboard & API Endpoints
  |
  +--> SQLite Database
  |      - users
  |      - datasets
  |      - training_runs
  |      - model_metrics
  |      - predictions
  |      - security_events
  |      - system_settings
  |
  +--> Preprocessing Pipeline
         - normalize_sql_text
         - tokenize_sql_text
         - TF-IDF conversion
         - Chi-square feature selection
         - sequence encoding
         - padding
  |
  +--> Model Registry
         - CNN
         - LSTM
         - GRU
         - CNN-LSTM
         - CNN-GRU
  |
  +--> Visualization Layer
         - Chart.js
         - Dashboard metrics
         - confusion matrix and training curves
```

The architecture is intentionally modular: detection logic, training logic, and security logging are separated so the project remains maintainable and supports future background-task execution.
