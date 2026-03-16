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

import java.net.URL;
import java.sql.*;
import java.util.*;

import generic.lsh.vector.LSHVector;
import generic.lsh.vector.VectorCompare;
import ghidra.features.bsim.query.*;
import ghidra.features.bsim.query.clickhouse.BSimClickHouseDBConnectionManager.BSimClickHouseDataSource;
import ghidra.features.bsim.query.client.AbstractSQLFunctionDatabase;
import ghidra.features.bsim.query.client.Configuration;
import ghidra.features.bsim.query.description.*;
import ghidra.features.bsim.query.elastic.Base64VectorFactory;
import ghidra.features.bsim.query.protocol.*;

/**
 * BSim database implementation backed by ClickHouse.
 * <p>
 * Extends {@link AbstractSQLFunctionDatabase} with ClickHouse-specific behavior:
 * <ul>
 *   <li>ReplacingMergeTree with FINAL for deduplicated reads (no UPDATE support)</li>
 *   <li>Lightweight DELETE instead of transactional deletes</li>
 *   <li>No transaction support — beginTransaction/endTransaction are best-effort</li>
 *   <li>Array-based vector storage with pure-SQL cosine similarity</li>
 *   <li>Full-text inverted index on LSH bin tokens for candidate filtering</li>
 *   <li>dictGet() for lookup table JOINs</li>
 * </ul>
 */
public class ClickHouseFunctionDatabase extends AbstractSQLFunctionDatabase<Base64VectorFactory> {

	public static final int OVERVIEW_FUNCS_PER_STAGE = 1024;
	public static final int QUERY_FUNCS_PER_STAGE = 256;

	// Indicates the version of the db table configuration.
	public static final int LAYOUT_VERSION = 1;

	private final BSimClickHouseDataSource clickhouseDs;

	private ClickHouseVectorTable vectorTable;

	/**
	 * Construct a ClickHouse function database from a URL.
	 * @param bsimURL URL in the form clickhouse://host:port/dbname
	 * @param async true if database commits should be asynchronous (ignored for ClickHouse)
	 */
	public ClickHouseFunctionDatabase(URL bsimURL, boolean async) {
		this(BSimClickHouseDBConnectionManager.getDataSource(new BSimServerInfo(bsimURL)));
	}

	/**
	 * Construct a ClickHouse function database from server info.
	 * @param serverInfo ClickHouse BSim server info
	 */
	public ClickHouseFunctionDatabase(BSimServerInfo serverInfo) {
		this(BSimClickHouseDBConnectionManager.getDataSource(serverInfo));
	}

	private ClickHouseFunctionDatabase(BSimClickHouseDataSource ds) {
		super(ds, new Base64VectorFactory(), LAYOUT_VERSION);
		clickhouseDs = ds;
		vectorTable = new ClickHouseVectorTable(vectorFactory);

		// Replace base class table objects with ClickHouse-specific implementations.
		// The super() constructor creates Postgres-style table objects; we swap them
		// out here because ClickHouse needs different DDL, ID generation, and DML.
		archtable = new ClickHouseSQLStringTable("archtable", 1000);
		compilertable = new ClickHouseSQLStringTable("comptable", 1000);
		repositorytable = new ClickHouseSQLStringTable("repotable", 1000);
		pathtable = new ClickHouseSQLStringTable("pathtable", 1000);
		catstringtable = new ClickHouseSQLStringTable("catstringtable", 1000);

		keyValueTable = new ClickHouseKeyValueTable();
		exeCategoryTable =
			new ghidra.features.bsim.query.client.tables.ExeToCategoryTable(catstringtable);
		exeTable = new ClickHouseExeTable(
			archtable, compilertable, repositorytable, pathtable, exeCategoryTable);
		descTable = new ClickHouseDescriptionTable(exeTable);
	}

	@Override
	public void close() {
		vectorTable.close();
		super.close();
	}

	@Override
	protected void setConnectionOnTables(Connection db) {
		vectorTable.setConnection(db);
		super.setConnectionOnTables(db);
	}

	// -------------------------------------------------------------------------
	// Database lifecycle
	// -------------------------------------------------------------------------

	@Override
	protected void generateRawDatabase() throws SQLException {
		// ClickHouse creates the database via the JDBC connection URL.
		// If the database doesn't exist, we create it explicitly.
		Connection c = initConnection();
		String dbName = clickhouseDs.getServerInfo().getDBName();
		try (Statement st = c.createStatement()) {
			st.executeUpdate("CREATE DATABASE IF NOT EXISTS " + dbName);
		}
	}

	@Override
	protected void createDatabase(Configuration config) throws SQLException {
		try {
			generateRawDatabase();
			trackcallgraph = config.info.trackcallgraph;

			Connection conn = initConnection();
			setConnectionOnTables(conn);

			try (Statement st = conn.createStatement()) {
				// Create all tables with ClickHouse-compatible DDL
				createClickHouseTables(st);

				// Write configuration to keyvaluetable via direct INSERT
				// (KeyValueTable.insert() uses UPDATE which ClickHouse does not support)
				writeClickHouseBasicInfo(conn, config);

				// Install weights
				double[] weightArray = config.weightfactory.toArray();
				for (int i = 0; i < weightArray.length; i++) {
					weightTable.insert(i, weightArray[i]);
				}

				// Install IDF lookup
				int[] intArray = config.idflookup.toArray();
				for (int i = 0; i < intArray.length; i += 2) {
					idfLookupTable.insert(intArray[i + 1], intArray[i]);
				}

				// Create vector table and ClickHouse dictionaries
				vectorTable.initBinGenerator(config.k, config.L);
				vectorTable.create(st);
				createDictionaries(st);
			}
		}
		catch (final SQLException err) {
			throw new SQLException("Could not create ClickHouse database: " + err.getMessage());
		}
	}

	/**
	 * Create all BSim tables using ClickHouse-native DDL.
	 * <p>
	 * ClickHouse requires ENGINE and ORDER BY clauses on every table and does not support
	 * SERIAL, PRIMARY KEY constraints, UNIQUE constraints, or standard SQL types like TEXT.
	 * Per {@code schema-pk-prioritize-filters} and {@code schema-pk-cardinality-order},
	 * ORDER BY columns are chosen to match the primary query access patterns.
	 */
	private void createClickHouseTables(Statement st) throws SQLException {
		// keyvaluetable — config storage, keyed by name
		st.executeUpdate(
			"CREATE TABLE IF NOT EXISTS keyvaluetable (" +
				"key String, value String" +
				") ENGINE = ReplacingMergeTree() ORDER BY key");

		// String lookup tables (architecture, compiler, repository, path, category strings)
		String[] stringTables =
			{"archtable", "comptable", "repotable", "pathtable", "catstringtable"};
		for (String name : stringTables) {
			st.executeUpdate(
				"CREATE TABLE IF NOT EXISTS " + name + " (" +
					"id UInt32, val String" +
					") ENGINE = ReplacingMergeTree() ORDER BY id");
		}

		// exetable — one row per ingested executable
		st.executeUpdate(
			"CREATE TABLE IF NOT EXISTS exetable (" +
				"id UInt32, md5 String, name_exec String, " +
				"architecture UInt32, name_compiler UInt32, " +
				"ingest_date DateTime64(3, 'UTC'), " +
				"repository UInt32, path UInt32" +
				") ENGINE = ReplacingMergeTree() ORDER BY (md5, id)");
		st.executeUpdate(
			"ALTER TABLE exetable ADD INDEX IF NOT EXISTS idx_name " +
				"name_exec TYPE bloom_filter GRANULARITY 4");

		// execattable — executable-to-category mapping
		st.executeUpdate(
			"CREATE TABLE IF NOT EXISTS execattable (" +
				"id_exe UInt32, id_type UInt32, id_category UInt32" +
				") ENGINE = MergeTree() ORDER BY (id_exe, id_category)");

		// desctable — one row per function description.
		// id_signature stores calcUniqueHash() values which are signed Java longs — must be Int64.
		// id is a sequential counter, also Int64 to avoid JDBC UInt64 overflow on getLong().
		st.executeUpdate(
			"CREATE TABLE IF NOT EXISTS desctable (" +
				"id Int64, name_func String, id_exe UInt32, " +
				"id_signature Int64, flags UInt32, addr Int64" +
				") ENGINE = ReplacingMergeTree() ORDER BY (id_signature, id_exe, id)");
		st.executeUpdate(
			"ALTER TABLE desctable ADD INDEX IF NOT EXISTS idx_exe " +
				"id_exe TYPE bloom_filter GRANULARITY 4");

		// callgraphtable
		if (trackcallgraph) {
			st.executeUpdate(
				"CREATE TABLE IF NOT EXISTS callgraphtable (" +
					"src UInt64, dest UInt64" +
					") ENGINE = MergeTree() ORDER BY (src, dest)");
		}

		// weighttable — LSH weight parameters
		st.executeUpdate(
			"CREATE TABLE IF NOT EXISTS weighttable (" +
				"id UInt32, weight Float64" +
				") ENGINE = MergeTree() ORDER BY id");

		// idflookup — IDF lookup table
		st.executeUpdate(
			"CREATE TABLE IF NOT EXISTS idflookup (" +
				"hash Int64, lookup UInt32" +
				") ENGINE = MergeTree() ORDER BY hash");
	}

	/**
	 * Write database configuration to keyvaluetable using direct INSERT statements.
	 * This bypasses {@code KeyValueTable.insert()} which uses UPDATE (unsupported in CH).
	 */
	private void writeClickHouseBasicInfo(Connection conn, Configuration config)
			throws SQLException {
		DatabaseInformation info = config.info;
		String sql = "INSERT INTO keyvaluetable (key, value) VALUES (?, ?)";
		try (PreparedStatement ps = conn.prepareStatement(sql)) {
			insertKV(ps, "name", info.databasename);
			insertKV(ps, "owner", info.owner);
			insertKV(ps, "description", info.description);
			insertKV(ps, "major", Integer.toString(info.major));
			insertKV(ps, "minor", Integer.toString(info.minor));
			insertKV(ps, "settings", Integer.toString(info.settings));
			insertKV(ps, "layout", Integer.toString(info.layout_version));
			insertKV(ps, "readonly", info.readonly ? "t" : "f");
			insertKV(ps, "trackcallgraph", info.trackcallgraph ? "t" : "f");

			String datename = info.dateColumnName;
			if (datename == null) {
				datename = "Ingest Date";
			}
			insertKV(ps, "datecolumn", datename);

			// Executable categories
			if (info.execats == null) {
				insertKV(ps, "execatcount", "0");
			}
			else {
				insertKV(ps, "execatcount", Integer.toString(info.execats.size()));
				for (int i = 0; i < info.execats.size(); i++) {
					insertKV(ps, "execat" + (i + 1), info.execats.get(i));
				}
			}

			// Function tags
			if (info.functionTags == null) {
				insertKV(ps, "functiontagcount", "0");
			}
			else {
				insertKV(ps, "functiontagcount",
					Integer.toString(info.functionTags.size()));
				for (int i = 0; i < info.functionTags.size(); i++) {
					insertKV(ps, "functiontag" + (i + 1), info.functionTags.get(i));
				}
			}

			// BSim LSH parameters
			insertKV(ps, "k", Integer.toString(config.k));
			insertKV(ps, "L", Integer.toString(config.L));
		}
	}

	private static void insertKV(PreparedStatement ps, String key, String value)
			throws SQLException {
		ps.setString(1, key);
		ps.setString(2, value);
		ps.executeUpdate();
	}

	private void createDictionaries(Statement st) throws SQLException {
		String[] tables = {"archtable", "comptable", "repotable", "pathtable"};
		String[] dicts = {"arch_dict", "comp_dict", "repo_dict", "path_dict"};
		for (int i = 0; i < tables.length; i++) {
			st.executeUpdate(
				"CREATE DICTIONARY IF NOT EXISTS " + dicts[i] +
					" (id UInt32, val String)" +
					" PRIMARY KEY id" +
					" SOURCE(CLICKHOUSE(TABLE '" + tables[i] + "'))" +
					" LAYOUT(FLAT())" +
					" LIFETIME(MIN 300 MAX 360)");
		}
	}

	@Override
	protected void initializeDatabase(Configuration config) throws SQLException {
		super.initializeDatabase(config);
		// Initialize bin generator after config is loaded from keyvaluetable
		vectorTable.initBinGenerator(config.k, config.L);
	}

	@Override
	protected void dropDatabase() throws SQLException {
		close();

		String dbName = clickhouseDs.getServerInfo().getDBName();
		// Reconnect to default database to drop
		try (Connection c = clickhouseDs.getConnection();
				Statement st = c.createStatement()) {
			st.executeUpdate("DROP DATABASE IF EXISTS " + dbName);
		}
	}

	// -------------------------------------------------------------------------
	// Transaction handling — ClickHouse JDBC v2 doesn't support transactions
	// -------------------------------------------------------------------------

	@Override
	protected Connection beginTransaction(boolean lockTablesForWrite) throws SQLException {
		// ClickHouse doesn't support transactions; just return the connection
		return initConnection();
	}

	@Override
	protected void endTransaction(boolean commit) throws SQLException {
		// No-op for ClickHouse — no transaction to commit or rollback
	}

	@Override
	protected void lockTablesForWrite() throws SQLException {
		// No-op — ClickHouse doesn't use table-level locking
	}

	// -------------------------------------------------------------------------
	// Vector operations
	// -------------------------------------------------------------------------

	@Override
	protected long storeSignatureRecord(SignatureRecord sigrec) throws SQLException {
		return vectorTable.storeVector(sigrec.getLSHVector(), 1);
	}

	@Override
	protected int deleteVectors(long id, int countdiff) throws SQLException {
		return vectorTable.deleteVector(id, countdiff);
	}

	@Override
	protected VectorResult queryVectorId(long id) throws SQLException {
		VectorResult result = vectorTable.queryVectorById(id);
		if (result == null) {
			throw new SQLException("Bad vector table rowid: " + id);
		}
		return result;
	}

	@Override
	protected int queryNearestVector(List<VectorResult> resultset, LSHVector vec,
			double simthresh, double sigthresh, int max) throws SQLException {
		List<VectorResult> results =
			vectorTable.queryNearest(vec, simthresh, sigthresh, max);
		resultset.addAll(results);
		return results.size();
	}

	@Override
	protected void queryNearestVector(QueryNearestVector query) throws SQLException {
		ResponseNearestVector response = query.nearresponse;
		response.totalvec = 0;
		response.totalmatch = 0;
		response.uniquematch = 0;

		int vectormax = query.vectormax == 0 ? 2000000 : query.vectormax;

		Iterator<FunctionDescription> iter = query.manage.listAllFunctions();
		while (iter.hasNext()) {
			FunctionDescription frec = iter.next();
			SignatureRecord srec = frec.getSignatureRecord();
			if (srec == null) {
				continue;
			}
			LSHVector thevec = srec.getLSHVector();
			double selfSig = vectorFactory.getSelfSignificance(thevec);
			if (selfSig < query.signifthresh) {
				continue;
			}

			response.totalvec += 1;

			List<VectorResult> resultset = new ArrayList<>();
			queryNearestVector(resultset, thevec, query.thresh, query.signifthresh, vectormax);
			if (resultset.isEmpty()) {
				continue;
			}

			SimilarityVectorResult simres = new SimilarityVectorResult(frec);
			simres.addNotes(resultset);
			response.totalmatch += simres.getTotalCount();
			if (simres.getTotalCount() == 1) {
				response.uniquematch += 1;
			}
			response.result.add(simres);
		}
	}

	// -------------------------------------------------------------------------
	// Query dispatch
	// -------------------------------------------------------------------------

	@Override
	public QueryResponseRecord doQuery(BSimQuery<?> query, Connection c)
			throws SQLException, LSHException, DatabaseNonFatalException {

		if (query instanceof PrewarmRequest preWarmRequest) {
			preWarmRequest.buildResponseTemplate();
			preWarmRequest.prewarmresponse.operationSupported = false;
		}
		else if (query instanceof PasswordChange passwordChangeRequest) {
			passwordChangeRequest.buildResponseTemplate();
			passwordChangeRequest.passwordResponse.changeSuccessful = false;
			passwordChangeRequest.passwordResponse.errorMessage =
				"Unsupported operation for ClickHouse backend";
		}
		else if (query instanceof AdjustVectorIndex q) {
			q.buildResponseTemplate();
			q.adjustresponse.operationSupported = false;
		}
		else {
			return super.doQuery(query, c);
		}
		return query.getResponse();
	}

	// -------------------------------------------------------------------------
	// SQL dialect
	// -------------------------------------------------------------------------

	@Override
	public String formatBitAndSQL(String v1, String v2) {
		return "bitAnd(" + v1 + "," + v2 + ")";
	}

	@Override
	public int getQueriedFunctionsPerStage() {
		return QUERY_FUNCS_PER_STAGE;
	}

	@Override
	public int getOverviewFunctionsPerStage() {
		return OVERVIEW_FUNCS_PER_STAGE;
	}
}
