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
import java.util.HashMap;
import java.util.Map;

import ghidra.features.bsim.query.client.tables.SQLStringTable;

/**
 * ClickHouse-specific replacement for {@link SQLStringTable}.
 * <p>
 * Key differences from the PostgreSQL version:
 * <ul>
 *   <li>Uses hash-based IDs instead of SERIAL auto-increment</li>
 *   <li>Direct INSERT (no DEFAULT, no getGeneratedKeys)</li>
 *   <li>Table creation is a no-op (handled by ClickHouseFunctionDatabase)</li>
 *   <li>ReplacingMergeTree handles deduplication on re-insert</li>
 * </ul>
 * These tables are tiny (less than 1000 entries for architectures, compilers, etc.)
 * so 31-bit hash collisions are negligible.
 */
public class ClickHouseSQLStringTable extends SQLStringTable {

	private final String chTableName;
	private Connection chDb;

	// Own write cache since the parent's cache fields are private
	private final Map<String, Long> valToId = new HashMap<>();

	public ClickHouseSQLStringTable(String name, int maxloaded) {
		super(name, maxloaded);
		this.chTableName = name;
	}

	@Override
	public void setConnection(Connection db) {
		super.setConnection(db);
		this.chDb = db;
	}

	@Override
	public void createTable() throws SQLException {
		// No-op: tables are created in ClickHouseFunctionDatabase.createClickHouseTables()
	}

	@Override
	public long writeString(String val) throws SQLException {
		if (val == null || val.length() == 0) {
			return 0;
		}

		// Check our write cache first
		Long cached = valToId.get(val);
		if (cached != null) {
			return cached;
		}

		// Check database (parent's readStringId is public and uses standard SELECT)
		long id = readStringId(val);
		if (id != 0) {
			valToId.put(val, id);
			return id;
		}

		// New string — compute hash-based ID and INSERT directly
		id = computeStringId(val);
		try (PreparedStatement ps = chDb.prepareStatement(
				"INSERT INTO " + chTableName + " (id, val) VALUES (?, ?)")) {
			ps.setInt(1, (int) id);
			ps.setString(2, val);
			ps.executeUpdate();
		}
		valToId.put(val, id);
		return id;
	}

	/**
	 * Compute a deterministic, non-zero 31-bit ID from a string value.
	 * With < 1000 unique values per table, collision probability is ~0.00002%.
	 */
	private static long computeStringId(String val) {
		long h = val.hashCode() & 0x7FFFFFFFL; // positive 31-bit
		return h == 0 ? 1 : h;
	}

	@Override
	public void close() {
		valToId.clear();
		chDb = null;
		super.close();
	}
}
