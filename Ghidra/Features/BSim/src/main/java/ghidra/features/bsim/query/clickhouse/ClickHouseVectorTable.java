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

import java.io.*;
import java.sql.*;
import java.util.ArrayList;
import java.util.List;

import generic.lsh.vector.HashEntry;
import generic.lsh.vector.LSHVector;
import ghidra.features.bsim.query.client.LSHBinGenerator;
import ghidra.features.bsim.query.client.tables.CachedStatement;
import ghidra.features.bsim.query.client.tables.SQLComplexTable;
import ghidra.features.bsim.query.description.VectorResult;
import ghidra.features.bsim.query.elastic.Base64Lite;
import ghidra.features.bsim.query.elastic.Base64VectorFactory;

/**
 * Manages the ClickHouse vector table (vectable) for BSim similarity search.
 * <p>
 * Uses ReplacingMergeTree(version) for upsert semantics and a full-text inverted
 * index on bin_tokens for LSH candidate filtering. Similarity scoring uses
 * ClickHouse's arraySum/has() array lambda functions — no UDFs needed.
 * <p>
 * The parallel-array storage (hashes, tfs, coeffs) enables pure-SQL cosine
 * similarity computation. The vec_b64 column preserves exact compatibility
 * with Ghidra's Java-side vector deserialization.
 */
public class ClickHouseVectorTable extends SQLComplexTable {

	public static final String TABLE_NAME = "vectable";

	/** Max number of bin tokens to include in hasAnyToken() candidate filter */
	private static final int MAX_BIN_TOKENS_FOR_QUERY = 64;

	private final Base64VectorFactory vectorFactory;
	private LSHBinGenerator binGenerator;

	private final CachedStatement<PreparedStatement> selectByIdStmt = new CachedStatement<>();
	private final CachedStatement<PreparedStatement> selectCountVersionByIdStmt =
		new CachedStatement<>();

	public ClickHouseVectorTable(Base64VectorFactory factory) {
		super(TABLE_NAME, "id");
		this.vectorFactory = factory;
	}

	/**
	 * Initialize the LSH bin generator with the given parameters.
	 * Must be called after database configuration is loaded.
	 * @param k number of hash bits per bin ID
	 * @param L number of bin tables
	 */
	public void initBinGenerator(int k, int L) {
		this.binGenerator = new LSHBinGenerator(k, L);
	}

	@Override
	public void close() {
		selectByIdStmt.close();
		selectCountVersionByIdStmt.close();
		super.close();
	}

	@Override
	public void create(Statement st) throws SQLException {
		st.executeUpdate(
			"CREATE TABLE IF NOT EXISTS " + TABLE_NAME + " (" +
				"id         Int64," +
				"count      UInt32," +
				"hashes     Array(UInt32)," +
				"tfs        Array(UInt16)," +
				"coeffs     Array(Float64)," +
				"length     Float64," +
				"vec_b64    String," +
				"bin_tokens String," +
				"version    UInt64 DEFAULT 0" +
				") ENGINE = ReplacingMergeTree(version) ORDER BY id");
		st.executeUpdate(
			"ALTER TABLE " + TABLE_NAME +
				" ADD INDEX IF NOT EXISTS idx_bins bin_tokens " +
				"TYPE text(tokenizer = splitByNonAlpha) GRANULARITY 1");
	}

	@Override
	public long insert(Object... arguments) throws SQLException {
		throw new UnsupportedOperationException(
			"Use storeVector() for ClickHouse vector insertion");
	}

	/**
	 * Store a vector, creating or incrementing count if it already exists.
	 * Uses ReplacingMergeTree(version) — inserts a new row with bumped version;
	 * ClickHouse deduplicates on merge keeping the highest version.
	 *
	 * @param vec the LSH vector to store
	 * @param countDiff the count increment (typically 1)
	 * @return the vector's unique hash ID
	 * @throws SQLException if a database error occurs
	 */
	public long storeVector(LSHVector vec, int countDiff) throws SQLException {
		long vecHash = vec.calcUniqueHash();

		// Check if vector already exists
		PreparedStatement ps = selectCountVersionByIdStmt.prepareIfNeeded(
			() -> db.prepareStatement(
				"SELECT count, version FROM " + TABLE_NAME + " WHERE id = ?"));
		ps.setLong(1, vecHash);
		try (ResultSet rs = ps.executeQuery()) {
			if (rs.next()) {
				int existingCount = rs.getInt(1);
				long existingVersion = rs.getLong(2);
				insertVectorRow(vec, vecHash, existingCount + countDiff,
					existingVersion + 1);
				return vecHash;
			}
		}
		// New vector
		insertVectorRow(vec, vecHash, countDiff, 1);
		return vecHash;
	}

	private void insertVectorRow(LSHVector vec, long vecHash, int count, long version)
			throws SQLException {

		HashEntry[] entries = vec.getEntries();
		int numEntries = entries.length;

		// Build parallel arrays
		StringBuilder hashesArr = new StringBuilder("[");
		
		StringBuilder tfsArr = new StringBuilder("[");
		StringBuilder coeffsArr = new StringBuilder("[");
		for (int i = 0; i < numEntries; i++) {
			if (i > 0) {
				hashesArr.append(',');
				tfsArr.append(',');
				coeffsArr.append(',');
			}
			// Convert signed int hash to unsigned UInt32 representation
			hashesArr.append(Integer.toUnsignedString(entries[i].getHash()));
			tfsArr.append(entries[i].getTF());
			coeffsArr.append(entries[i].getCoeff());
		}
		hashesArr.append(']');
		tfsArr.append(']');
		coeffsArr.append(']');

		// Base64 serialization for Java-side deserialization
		StringBuilder b64 = new StringBuilder();
		vec.saveBase64(b64, Base64Lite.encode);

		// Generate LSH bin tokens
		String binTokens = binGenerator != null ? binGenerator.generateBinTokens(vec) : "";

		// ClickHouse JDBC works best with inline SQL for array types
		String sql = "INSERT INTO " + TABLE_NAME +
			" (id, count, hashes, tfs, coeffs, length, vec_b64, bin_tokens, version)" +
			" VALUES (" +
			vecHash + ", " +
			count + ", " +
			hashesArr + ", " +
			tfsArr + ", " +
			coeffsArr + ", " +
			vec.getLength() + ", " +
			"'" + b64.toString().replace("'", "\\'") + "', " +
			"'" + binTokens.replace("'", "\\'") + "', " +
			version + ")";

		try (Statement st = db.createStatement()) {
			st.executeUpdate(sql);
		}
	}

	/**
	 * Query for vectors similar to the given query vector using ClickHouse
	 * array functions for weighted cosine similarity computation.
	 *
	 * @param queryVec the query vector
	 * @param simThresh similarity threshold (0..1)
	 * @param sigThresh significance threshold
	 * @param maxResults maximum number of results
	 * @return list of matching vector results sorted by similarity descending
	 * @throws SQLException if a database error occurs
	 */
	public List<VectorResult> queryNearest(LSHVector queryVec, double simThresh,
			double sigThresh, int maxResults) throws SQLException {

		HashEntry[] entries = queryVec.getEntries();
		int numEntries = entries.length;
		if (numEntries == 0) {
			return new ArrayList<>();
		}

		// Build query hash and coeff arrays as ClickHouse array literals
		StringBuilder qHashesArr = new StringBuilder("[");
		StringBuilder qCoeffsArr = new StringBuilder("[");
		for (int i = 0; i < numEntries; i++) {
			if (i > 0) {
				qHashesArr.append(',');
				qCoeffsArr.append(',');
			}
			qHashesArr.append(Integer.toUnsignedString(entries[i].getHash()));
			qCoeffsArr.append(entries[i].getCoeff());
		}
		qHashesArr.append(']');
		qCoeffsArr.append(']');
		double qLength = queryVec.getLength();

		// Generate bin tokens for candidate filtering
		String binTokens = binGenerator != null ? binGenerator.generateBinTokens(queryVec) : "";
		String[] bins = binTokens.split(" ");

		// Build hasAnyToken array literal — OR semantics matches Elastic's match query behavior:
		// a candidate vector qualifies if it shares ANY LSH bin token with the query vector.
		// hasAnyToken(col, [tok1, tok2, ...]) uses the inverted index as a single operation.
		StringBuilder tokenArray = new StringBuilder("[");
		int binCount = Math.min(bins.length, MAX_BIN_TOKENS_FOR_QUERY);
		int added = 0;
		for (int i = 0; i < binCount; i++) {
			if (bins[i].isEmpty()) {
				continue;
			}
			if (added > 0) {
				tokenArray.append(',');
			}
			tokenArray.append('\'').append(bins[i]).append('\'');
			added++;
		}
		tokenArray.append(']');

		if (added == 0) {
			return new ArrayList<>();
		}

		// Build the similarity query using arraySum + has() lambda.
		// sim approximates cosine similarity: for matching hashes we use q_coeff^2 as a
		// proxy for q_coeff * v_coeff (exact lookup would require O(n^2) array correlation).
		// Callers re-score exactly from the returned vec_b64 if needed.
		String sql =
			"SELECT " +
				"id, count, " +
				"arraySum(" +
				"  (h, c) -> if(has(hashes, h), c * c, 0), " +
				"  " + qHashesArr + "::Array(UInt32), " +
				"  " + qCoeffsArr + "::Array(Float64)" +
				") / (" + qLength + " * length) AS sim, " +
				"(" +
				"  arraySum(" +
				"    (h, c) -> if(has(hashes, h), c * c, 0), " +
				"    " + qHashesArr + "::Array(UInt32), " +
				"    " + qCoeffsArr + "::Array(Float64)" +
				"  )" +
				"  - arraySum(h -> if(NOT has(hashes, h), 1, 0), " +
				"      " + qHashesArr + "::Array(UInt32))" +
				"    * (0.2 + 20.0 / greatest(length(hashes), " +
				"        toUInt32(" + numEntries + ")))" +
				"  - abs(toInt32(length(hashes)) - toInt32(" + numEntries + "))" +
				"    * (0.2 + 20.0 / greatest(length(hashes), " +
				"        toUInt32(" + numEntries + ")))" +
				") AS sig, " +
				"vec_b64 " +
				"FROM " + TABLE_NAME + " " +
				"WHERE hasAnyToken(bin_tokens, " + tokenArray + ") " +
				"HAVING sim > " + simThresh + " AND sig > " + sigThresh + " " +
				"ORDER BY sim DESC " +
				"LIMIT " + maxResults;

		List<VectorResult> results = new ArrayList<>();
		char[] vectorDecodeBuffer = Base64VectorFactory.allocateBuffer();
		try (Statement st = db.createStatement();
				ResultSet rs = st.executeQuery(sql)) {
			while (rs.next()) {
				long id = rs.getLong(1);
				int hitcount = rs.getInt(2);
				double sim = rs.getDouble(3);
				double sig = rs.getDouble(4);
				String b64 = rs.getString(5);

				LSHVector vec = null;
				if (b64 != null && !b64.isEmpty()) {
					try {
						Reader r = new StringReader(b64);
						vec = vectorFactory.restoreVectorFromBase64(r, vectorDecodeBuffer);
					}
					catch (IOException e) {
						throw new SQLException("Failed to deserialize vector: " + e.getMessage());
					}
				}
				results.add(new VectorResult(id, hitcount, sim, sig, vec));
			}
		}
		return results;
	}

	/**
	 * Query a single vector by its ID.
	 * @param id vector ID (unique hash)
	 * @return the vector result, or null if not found
	 * @throws SQLException if a database error occurs
	 */
	public VectorResult queryVectorById(long id) throws SQLException {
		PreparedStatement ps = selectByIdStmt.prepareIfNeeded(
			() -> db.prepareStatement(
				"SELECT id, count, vec_b64 FROM " + TABLE_NAME + " WHERE id = ?"));
		ps.setLong(1, id);
		try (ResultSet rs = ps.executeQuery()) {
			if (!rs.next()) {
				return null;
			}
			long vid = rs.getLong(1);
			int count = rs.getInt(2);
			String b64 = rs.getString(3);

			LSHVector vec = null;
			if (b64 != null && !b64.isEmpty()) {
				try {
					char[] buf = Base64VectorFactory.allocateBuffer();
					Reader r = new StringReader(b64);
					vec = vectorFactory.restoreVectorFromBase64(r, buf);
				}
				catch (IOException e) {
					throw new SQLException("Failed to deserialize vector: " + e.getMessage());
				}
			}
			return new VectorResult(vid, count, 0, 0, vec);
		}
	}

	/**
	 * Delete or decrement a vector's count.
	 * Uses ReplacingMergeTree semantics: re-insert with decremented count and
	 * bumped version, or use lightweight DELETE if count reaches zero.
	 *
	 * @param id the vector ID
	 * @param countDiff the count to subtract
	 * @return 0 if decremented, 1 if deleted, -1 if not found
	 * @throws SQLException if a database error occurs
	 */
	public int deleteVector(long id, int countDiff) throws SQLException {
		// Read current count and version
		int currentCount;
		long currentVersion;
		PreparedStatement ps = selectCountVersionByIdStmt.prepareIfNeeded(
			() -> db.prepareStatement(
				"SELECT count, version FROM " + TABLE_NAME + " WHERE id = ?"));
		ps.setLong(1, id);
		try (ResultSet rs = ps.executeQuery()) {
			if (!rs.next()) {
				return -1;
			}
			currentCount = rs.getInt(1);
			currentVersion = rs.getLong(2);
		}

		if (currentCount <= countDiff) {
			// Delete entirely using lightweight DELETE
			try (Statement st = db.createStatement()) {
				st.executeUpdate("DELETE FROM " + TABLE_NAME + " WHERE id = " + id);
			}
			return 1;
		}

		// Decrement count: re-insert with bumped version
		try (Statement st = db.createStatement()) {
			st.executeUpdate(
				"INSERT INTO " + TABLE_NAME +
					" SELECT id, " + (currentCount - countDiff) + " AS count, " +
					"hashes, tfs, coeffs, length, vec_b64, bin_tokens, " +
					(currentVersion + 1) + " AS version " +
					"FROM " + TABLE_NAME + " WHERE id = " + id);
		}
		return 0;
	}
}
