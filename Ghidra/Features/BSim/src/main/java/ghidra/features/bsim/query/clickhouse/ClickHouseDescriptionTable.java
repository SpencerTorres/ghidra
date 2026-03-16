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
import java.util.concurrent.atomic.AtomicLong;

import ghidra.features.bsim.query.client.tables.DescriptionTable;
import ghidra.features.bsim.query.client.tables.ExeTable;
import ghidra.features.bsim.query.description.FunctionDescription;
import ghidra.features.bsim.query.description.SignatureRecord;

/**
 * ClickHouse-specific replacement for {@link DescriptionTable}.
 * <p>
 * Key differences from the PostgreSQL version:
 * <ul>
 *   <li>Self-initializing counter for ID generation (no BIGSERIAL)</li>
 *   <li>Direct INSERT with explicit ID (no DEFAULT, no getGeneratedKeys)</li>
 *   <li>Table creation is a no-op (handled by ClickHouseFunctionDatabase)</li>
 * </ul>
 * All SELECT queries in the parent class use standard SQL (no Postgres-specific
 * functions) so they work against ClickHouse without modification.
 */
public class ClickHouseDescriptionTable extends DescriptionTable {

	private static final String CH_INSERT_STMT =
		"INSERT INTO desctable (id, name_func, id_exe, id_signature, flags, addr)" +
			" VALUES (?, ?, ?, ?, ?, ?)";

	private PreparedStatement chInsertPs;

	/** Self-initializing counter — lazy-loaded from SELECT max(id) on first insert */
	private AtomicLong nextId;

	public ClickHouseDescriptionTable(ExeTable exeTable) {
		super(exeTable);
	}

	@Override
	public void create(Statement st) throws SQLException {
		// No-op: table is created in ClickHouseFunctionDatabase.createClickHouseTables()
	}

	private synchronized long getNextId() throws SQLException {
		if (nextId == null) {
			try (Statement st = db.createStatement();
					ResultSet rs = st.executeQuery(
						"SELECT max(id) FROM desctable")) {
				long max = 0;
				if (rs.next()) {
					max = rs.getLong(1);
				}
				nextId = new AtomicLong(max + 1);
			}
		}
		return nextId.getAndIncrement();
	}

	@Override
	public long insert(Object... arguments) throws SQLException {
		if (arguments == null || arguments.length != 1 ||
			!(arguments[0] instanceof FunctionDescription)) {
			throw new IllegalArgumentException(
				"Insert method for DescriptionTable must take exactly one " +
					"FunctionDescription argument");
		}

		FunctionDescription func = (FunctionDescription) arguments[0];
		SignatureRecord srec = func.getSignatureRecord();
		long vecid = 0;
		if (srec != null) {
			vecid = srec.getVectorId();
		}

		if (chInsertPs == null || chInsertPs.isClosed()) {
			chInsertPs = db.prepareStatement(CH_INSERT_STMT);
		}

		long id = getNextId();
		chInsertPs.setLong(1, id);
		chInsertPs.setString(2, func.getFunctionName());
		chInsertPs.setInt(3, (int) func.getExecutableRecord().getRowId().getLong());
		chInsertPs.setLong(4, vecid);
		chInsertPs.setInt(5, func.getFlags());
		chInsertPs.setLong(6, func.getAddress());
		chInsertPs.executeUpdate();

		return id;
	}

	@Override
	public void close() {
		if (chInsertPs != null) {
			try {
				chInsertPs.close();
			}
			catch (SQLException e) {
				// ignore
			}
			chInsertPs = null;
		}
		nextId = null;
		super.close();
	}
}
