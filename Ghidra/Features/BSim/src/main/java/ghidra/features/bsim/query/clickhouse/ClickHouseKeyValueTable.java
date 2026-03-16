/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package ghidra.features.bsim.query.clickhouse;

import java.sql.*;

import ghidra.features.bsim.query.client.tables.KeyValueTable;

/**
 * ClickHouse-specific replacement for {@link KeyValueTable}.
 * <p>
 * Key difference: uses INSERT-only upsert instead of UPDATE-then-INSERT.
 * The keyvaluetable uses ReplacingMergeTree ORDER BY key, so inserting
 * a duplicate key produces a new row that supersedes the old one on merge.
 * With {@code SET final = 1} on the connection, reads always see the latest value.
 */
public class ClickHouseKeyValueTable extends KeyValueTable {

	private static final String CH_INSERT_STMT =
		"INSERT INTO keyvaluetable (key, value) VALUES (?, ?)";

	private final CachedInsertStatement chInsertStatement = new CachedInsertStatement();

	@Override
	public void create(Statement st) throws SQLException {
		// No-op: table is created in ClickHouseFunctionDatabase.createClickHouseTables()
	}

	@Override
	public long insert(Object... arguments) throws SQLException {
		if (arguments == null || arguments.length != 2 || !(arguments[0] instanceof String) ||
			!(arguments[1] instanceof String)) {
			throw new IllegalArgumentException(
				"Insert method for KeyValueTable must take exactly two arguments: String and String");
		}

		String key = (String) arguments[0];
		String value = (String) arguments[1];

		// INSERT-only: ReplacingMergeTree deduplicates by key, keeping the latest row.
		// No UPDATE needed (ClickHouse does not support standard SQL UPDATE).
		PreparedStatement s = chInsertStatement.prepareIfNeeded();
		s.setString(1, key);
		s.setString(2, value);
		s.executeUpdate();
		return 0;
	}

	@Override
	public void close() {
		chInsertStatement.close();
		super.close();
	}

	/**
	 * Simple cached prepared statement that uses the parent's db connection.
	 * Avoids dependency on the CachedStatement utility since we can't easily
	 * access the parent's db field.
	 */
	private class CachedInsertStatement {
		private PreparedStatement ps;

		PreparedStatement prepareIfNeeded() throws SQLException {
			if (ps == null || ps.isClosed()) {
				// Access db via getValue's connection — get it from any successful query
				// Actually, db is set via setConnection() inherited from SQLComplexTable
				ps = db.prepareStatement(CH_INSERT_STMT);
			}
			return ps;
		}

		void close() {
			if (ps != null) {
				try {
					ps.close();
				}
				catch (SQLException e) {
					// ignore
				}
				ps = null;
			}
		}
	}
}
