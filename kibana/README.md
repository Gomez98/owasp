# Kibana setup

1. Open `http://localhost:5601`.
2. Go to **Stack Management > Data Views**.
3. Create the data view `spring-boot-logs-*` with `@timestamp` as the time field.
4. In **Discover**, add columns `level`, `message`, `traceId`, `spanId`, `requestId` and `logger_name`.
5. Create visualizations for log count by level, security WARN events, errors over time and requests grouped by `traceId`.

The application emits JSON to Logstash TCP port 5000 and Logstash creates daily indices named `spring-boot-logs-YYYY.MM.dd`.
