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
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import org.apache.commons.lang3.StringUtils;

import ghidra.features.bsim.query.LSHException;
import ghidra.features.bsim.query.client.tables.*;
import ghidra.features.bsim.query.description.*;

/**
 * ClickHouse-specific replacement for {@link ExeTable}.
 * <p>
 * Key differences from the PostgreSQL version:
 * <ul>
 *   <li>Self-initializing counter for ID generation (no SERIAL)</li>
 *   <li>Direct INSERT with explicit ID (no DEFAULT, no getGeneratedKeys)</li>
 *   <li>{@code toUnixTimestamp()} instead of {@code extract(epoch from)}</li>
 *   <li>Table creation is a no-op (handled by ClickHouseFunctionDatabase)</li>
 *   <li>UPDATE operations unsupported (ClickHouse has no standard SQL UPDATE)</li>
 * </ul>
 */
public class ClickHouseExeTable extends ExeTable {

	//@formatter:off
	private static final String CH_INSERT_STMT =
		"INSERT INTO exetable" +
		" (id, md5, name_exec, architecture, name_compiler, ingest_date, repository, path)" +
		" VALUES (?, ?, ?, ?, ?, ?, ?, ?)";

	/** ClickHouse uses toUnixTimestamp() instead of extract(epoch from ...) */
	private static final String CH_SELECT_COLS =
		"id, md5, name_exec, architecture, name_compiler, " +
		"toUnixTimestamp(ingest_date), repository, path";

	private static final String CH_SELECT_BY_NAME_STMT =
		"SELECT " + CH_SELECT_COLS + " FROM exetable WHERE name_exec = ? LIMIT ?";

	private static final String CH_SELECT_BY_ID_STMT =
		"SELECT " + CH_SELECT_COLS + " FROM exetable WHERE id = ?";

	private static final String CH_SELECT_BY_MD5_STMT =
		"SELECT " + CH_SELECT_COLS + " FROM exetable WHERE md5 = ?";
	//@formatter:on

	private final SQLStringTable chArchtable;
	private final SQLStringTable chCompilertable;
	private final SQLStringTable chRepositorytable;
	private final SQLStringTable chPathtable;

	private PreparedStatement chInsertPs;
	private PreparedStatement chSelectByNamePs;
	private PreparedStatement chSelectByIdPs;
	private PreparedStatement chSelectByMd5Ps;

	/** Self-initializing counter — lazy-loaded from SELECT max(id) on first insert */
	private AtomicInteger nextId;

	public ClickHouseExeTable(SQLStringTable archtable, SQLStringTable compilertable,
			SQLStringTable repositorytable, SQLStringTable pathtable,
			ExeToCategoryTable exeCategoryTable) {
		super(archtable, compilertable, repositorytable, pathtable, exeCategoryTable);
		this.chArchtable = archtable;
		this.chCompilertable = compilertable;
		this.chRepositorytable = repositorytable;
		this.chPathtable = pathtable;
	}

	@Override
	public void create(Statement st) throws SQLException {
		// No-op: table is created in ClickHouseFunctionDatabase.createClickHouseTables()
	}

	private synchronized int getNextId() throws SQLException {
		if (nextId == null) {
			try (Statement st = db.createStatement();
					ResultSet rs = st.executeQuery(
						"SELECT max(id) FROM exetable")) {
				int max = 0;
				if (rs.next()) {
					max = rs.getInt(1);
				}
				nextId = new AtomicInteger(max + 1);
			}
		}
		return nextId.getAndIncrement();
	}

	@Override
	public long insert(Object... arguments) throws SQLException {
		if (arguments == null || arguments.length != 1 ||
			!(arguments[0] instanceof ExecutableRecord)) {
			throw new IllegalArgumentException(
				"Insert method for ExeTable must take exactly one ExecutableRecord argument");
		}

		ExecutableRecord erec = (ExecutableRecord) arguments[0];

		if (chInsertPs == null || chInsertPs.isClosed()) {
			chInsertPs = db.prepareStatement(CH_INSERT_STMT);
		}

		int id = getNextId();
		long arch_id = chArchtable.writeString(erec.getArchitecture());
		long compiler_id = chCompilertable.writeString(erec.getNameCompiler());
		long repo_id = chRepositorytable.writeString(erec.getRepository());
		long path_id = chPathtable.writeString(erec.getPath());
		long milli = erec.getDate().getTime();

		OffsetDateTime odt =
			OffsetDateTime.ofInstant(Instant.ofEpochMilli(milli), ZoneId.systemDefault());

		chInsertPs.setInt(1, id);
		chInsertPs.setString(2, erec.getMd5());
		chInsertPs.setString(3, erec.getNameExec());
		chInsertPs.setInt(4, (int) arch_id);
		chInsertPs.setInt(5, (int) compiler_id);
		chInsertPs.setObject(6, odt);
		chInsertPs.setInt(7, (int) repo_id);
		chInsertPs.setInt(8, (int) path_id);
		chInsertPs.executeUpdate();

		return id;
	}

	@Override
	public int queryNameExeMatch(List<ExecutableRecord> vecres, DescriptionManager res,
			String nm, int max) throws SQLException, LSHException {
		if (chSelectByNamePs == null || chSelectByNamePs.isClosed()) {
			chSelectByNamePs = db.prepareStatement(CH_SELECT_BY_NAME_STMT);
		}
		chSelectByNamePs.setString(1, nm);
		chSelectByNamePs.setInt(2, max > 0 ? max : 2000000);
		chSelectByNamePs.setFetchSize(50);
		try (ResultSet rs = chSelectByNamePs.executeQuery()) {
			return extractExecutableRows(rs, vecres, res, max);
		}
	}

	@Override
	public ExecutableRow querySingleExecutableId(long id) throws SQLException {
		if (chSelectByIdPs == null || chSelectByIdPs.isClosed()) {
			chSelectByIdPs = db.prepareStatement(CH_SELECT_BY_ID_STMT);
		}
		chSelectByIdPs.setInt(1, (int) id);
		try (ResultSet rs = chSelectByIdPs.executeQuery()) {
			if (!rs.next()) {
				throw new SQLException("Bad exetable rowid");
			}
			ExecutableRow row = new ExecutableRow();
			extractExecutableRow(rs, row);
			return row;
		}
	}

	@Override
	public ExecutableRow queryMd5ExeMatch(String md5) throws SQLException {
		if (chSelectByMd5Ps == null || chSelectByMd5Ps.isClosed()) {
			chSelectByMd5Ps = db.prepareStatement(CH_SELECT_BY_MD5_STMT);
		}
		chSelectByMd5Ps.setString(1, md5);
		try (ResultSet rs = chSelectByMd5Ps.executeQuery()) {
			if (!rs.next()) {
				return null;
			}
			ExecutableRow row = new ExecutableRow();
			extractExecutableRow(rs, row);
			return row;
		}
	}

	@Override
	public List<ExecutableRow> queryAllExe(int limit, String filterMd5, String filterExeName,
			long filterArch, long filterCompilerName, ExeTableOrderColumn sortColumn,
			boolean includeFakes) throws SQLException {

		if (StringUtils.isAnyBlank(filterMd5)) {
			filterMd5 = null;
		}
		if (StringUtils.isAnyBlank(filterExeName)) {
			filterExeName = null;
		}

		// Build dynamic SQL with ClickHouse-compatible timestamp extraction
		StringBuilder buffer = new StringBuilder();
		buffer.append("SELECT ").append(CH_SELECT_COLS).append(" FROM exetable ");

		if (filterMd5 != null || filterExeName != null || filterArch != 0 ||
			filterCompilerName != 0 || !includeFakes) {
			buffer.append("WHERE (");
			boolean needAnd = false;
			if (!includeFakes) {
				buffer.append("md5 NOT ILIKE 'bbbbbbbbaaaaaaaa%' ");
				needAnd = true;
			}
			if (filterMd5 != null) {
				if (needAnd) {
					buffer.append("AND ");
				}
				if (filterMd5.length() == 32) {
					buffer.append("md5 = ? ");
				}
				else {
					buffer.append("md5 ILIKE ? ");
					filterMd5 = filterMd5 + '%';
				}
				needAnd = true;
			}
			if (filterExeName != null) {
				if (needAnd) {
					buffer.append("AND ");
				}
				buffer.append("name_exec ILIKE ? ");
				filterExeName = '%' + filterExeName + '%';
				needAnd = true;
			}
			if (filterArch != 0) {
				if (needAnd) {
					buffer.append("AND ");
				}
				buffer.append("architecture = ? ");
				needAnd = true;
			}
			if (filterCompilerName != 0) {
				if (needAnd) {
					buffer.append("AND ");
				}
				buffer.append("name_compiler = ? ");
			}
			buffer.append(')');
		}
		if (sortColumn == ExeTableOrderColumn.NAME) {
			buffer.append(" ORDER BY name_exec ");
		}
		else {
			buffer.append(" ORDER BY md5 ");
		}
		buffer.append("LIMIT ?");

		int pos = 1;
		String query = buffer.toString();
		try (PreparedStatement ps = db.prepareStatement(query)) {
			if (filterMd5 != null) {
				ps.setString(pos++, filterMd5);
			}
			if (filterExeName != null) {
				ps.setString(pos++, filterExeName);
			}
			if (filterArch != 0) {
				ps.setInt(pos++, (int) filterArch);
			}
			if (filterCompilerName != 0) {
				ps.setInt(pos++, (int) filterCompilerName);
			}
			ps.setInt(pos, limit);

			try (ResultSet rs = ps.executeQuery()) {
				List<ExecutableRow> executables = new ArrayList<>();
				while (rs.next()) {
					ExecutableRow row = new ExecutableRow();
					executables.add(row);
					extractExecutableRow(rs, row);
				}
				return executables;
			}
		}
	}

	@Override
	public void updateExecutable(ExecutableRecord.Update rec) throws SQLException {
		throw new SQLException(
			"UPDATE operations are not yet supported for the ClickHouse backend");
	}

	@Override
	public void close() {
		closeStatement(chInsertPs);
		closeStatement(chSelectByNamePs);
		closeStatement(chSelectByIdPs);
		closeStatement(chSelectByMd5Ps);
		chInsertPs = null;
		chSelectByNamePs = null;
		chSelectByIdPs = null;
		chSelectByMd5Ps = null;
		nextId = null;
		super.close();
	}

	private static void closeStatement(PreparedStatement ps) {
		if (ps != null) {
			try {
				ps.close();
			}
			catch (SQLException e) {
				// ignore
			}
		}
	}
}
