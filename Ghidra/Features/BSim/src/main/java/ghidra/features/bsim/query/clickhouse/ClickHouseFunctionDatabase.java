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
			super.createDatabase(config);

			// Initialize bin generator from config
			vectorTable.initBinGenerator(config.k, config.L);

			Connection db = initConnection();
			try (Statement st = db.createStatement()) {
				vectorTable.create(st);

				// Create ClickHouse dictionaries for lookup table JOINs
				createDictionaries(st);
			}
		}
		catch (final SQLException err) {
			throw new SQLException("Could not create ClickHouse database: " + err.getMessage());
		}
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
