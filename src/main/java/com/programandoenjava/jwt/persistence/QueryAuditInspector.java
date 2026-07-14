package com.programandoenjava.jwt.persistence;

import java.util.Locale;
import org.hibernate.resource.jdbc.spi.StatementInspector;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Development-time audit. Hibernate should emit bind placeholders for external values.
 * This inspector logs SQL that looks like it contains a literal concatenated into a WHERE clause.
 */
public class QueryAuditInspector implements StatementInspector {
    private static final Logger log = LoggerFactory.getLogger(QueryAuditInspector.class);

    @Override
    public String inspect(String sql) {
        if (sql == null) return null;
        String normalized = sql.toLowerCase(Locale.ROOT).replaceAll("\\s+", " ");
        boolean dangerousDdl = normalized.matches(".*\\b(drop|truncate|alter)\\b.*");
        boolean suspiciousWhereLiteral = normalized.matches(".*\\bwhere\\b.*=\\s*'[^']+'.*");
        if (dangerousDdl || suspiciousWhereLiteral) {
            log.warn("Query audit detected suspicious SQL structure. Review repository parameterization: {}",
                    sql.substring(0, Math.min(sql.length(), 300)));
        }
        return sql;
    }
}
