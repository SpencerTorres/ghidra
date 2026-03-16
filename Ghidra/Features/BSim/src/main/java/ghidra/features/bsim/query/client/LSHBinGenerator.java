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
package ghidra.features.bsim.query.client;

import generic.lsh.vector.HashEntry;
import generic.lsh.vector.LSHVector;
import ghidra.features.bsim.query.elastic.Base64Lite;

/**
 * Shared utility for generating LSH bin IDs from an {@link LSHVector}.
 * <p>
 * This logic is extracted from the Elasticsearch plugin's LSHBinner class so that
 * it can be shared across backends (Elastic, ClickHouse, etc.) without depending
 * on Elasticsearch libraries.
 * <p>
 * The algorithm generates L bin IDs from a vector using locality-sensitive hashing.
 * Each bin ID is a combination of the bin table index and k bits derived from
 * dot-product sign bits with a random vector family computed via FFT.
 */
public class LSHBinGenerator {

	private static final char[] hashSignTable = new char[512];
	private static final int VEC_SIZE_UPPER = 5;
	private static final int LSH_HASHBASE = 0xd7e6a299;
	private static final int HASH_MULTIPLIER = 1103515245;
	private static final int HASH_ADDEND = 12345;

	static {
		int[] arr = new int[16];
		for (int i = 0; i < 16; ++i) {
			int hibit0ptr = i * 16;
			int hibit1ptr = (i + 16) * 16;
			for (int j = 0; j < 16; ++j) {
				arr[j] = 0;
			}
			arr[i] = 1;
			hashFft16(arr);
			for (int j = 0; j < 16; ++j) {
				if (arr[j] > 0) {
					hashSignTable[hibit0ptr + j] = '+';
					hashSignTable[hibit1ptr + j] = '-';
				}
				else {
					hashSignTable[hibit0ptr + j] = '-';
					hashSignTable[hibit1ptr + j] = '+';
				}
			}
		}
	}

	private static void hashFft16(int[] arr) {
		int x, y;

		x = arr[0]; y = arr[8]; arr[0] = x + y; arr[8] = x - y;
		x = arr[1]; y = arr[9]; arr[1] = x + y; arr[9] = x - y;
		x = arr[2]; y = arr[10]; arr[2] = x + y; arr[10] = x - y;
		x = arr[3]; y = arr[11]; arr[3] = x + y; arr[11] = x - y;
		x = arr[4]; y = arr[12]; arr[4] = x + y; arr[12] = x - y;
		x = arr[5]; y = arr[13]; arr[5] = x + y; arr[13] = x - y;
		x = arr[6]; y = arr[14]; arr[6] = x + y; arr[14] = x - y;
		x = arr[7]; y = arr[15]; arr[7] = x + y; arr[15] = x - y;

		x = arr[0]; y = arr[4]; arr[0] = x + y; arr[4] = x - y;
		x = arr[1]; y = arr[5]; arr[1] = x + y; arr[5] = x - y;
		x = arr[2]; y = arr[6]; arr[2] = x + y; arr[6] = x - y;
		x = arr[3]; y = arr[7]; arr[3] = x + y; arr[7] = x - y;
		x = arr[8]; y = arr[12]; arr[8] = x + y; arr[12] = x - y;
		x = arr[9]; y = arr[13]; arr[9] = x + y; arr[13] = x - y;
		x = arr[10]; y = arr[14]; arr[10] = x + y; arr[14] = x - y;
		x = arr[11]; y = arr[15]; arr[11] = x + y; arr[15] = x - y;

		x = arr[0]; y = arr[2]; arr[0] = x + y; arr[2] = x - y;
		x = arr[1]; y = arr[3]; arr[1] = x + y; arr[3] = x - y;
		x = arr[4]; y = arr[6]; arr[4] = x + y; arr[6] = x - y;
		x = arr[5]; y = arr[7]; arr[5] = x + y; arr[7] = x - y;
		x = arr[8]; y = arr[10]; arr[8] = x + y; arr[10] = x - y;
		x = arr[9]; y = arr[11]; arr[9] = x + y; arr[11] = x - y;
		x = arr[12]; y = arr[14]; arr[12] = x + y; arr[14] = x - y;
		x = arr[13]; y = arr[15]; arr[13] = x + y; arr[15] = x - y;

		x = arr[0]; y = arr[1]; arr[0] = x + y; arr[1] = x - y;
		x = arr[2]; y = arr[3]; arr[2] = x + y; arr[3] = x - y;
		x = arr[4]; y = arr[5]; arr[4] = x + y; arr[5] = x - y;
		x = arr[6]; y = arr[7]; arr[6] = x + y; arr[7] = x - y;
		x = arr[8]; y = arr[9]; arr[8] = x + y; arr[9] = x - y;
		x = arr[10]; y = arr[11]; arr[10] = x + y; arr[11] = x - y;
		x = arr[12]; y = arr[13]; arr[12] = x + y; arr[13] = x - y;
		x = arr[14]; y = arr[15]; arr[14] = x + y; arr[15] = x - y;
	}

	private static void hashFft16(double[] arr) {
		double x, y;

		x = arr[0]; y = arr[8]; arr[0] = x + y; arr[8] = x - y;
		x = arr[1]; y = arr[9]; arr[1] = x + y; arr[9] = x - y;
		x = arr[2]; y = arr[10]; arr[2] = x + y; arr[10] = x - y;
		x = arr[3]; y = arr[11]; arr[3] = x + y; arr[11] = x - y;
		x = arr[4]; y = arr[12]; arr[4] = x + y; arr[12] = x - y;
		x = arr[5]; y = arr[13]; arr[5] = x + y; arr[13] = x - y;
		x = arr[6]; y = arr[14]; arr[6] = x + y; arr[14] = x - y;
		x = arr[7]; y = arr[15]; arr[7] = x + y; arr[15] = x - y;

		x = arr[0]; y = arr[4]; arr[0] = x + y; arr[4] = x - y;
		x = arr[1]; y = arr[5]; arr[1] = x + y; arr[5] = x - y;
		x = arr[2]; y = arr[6]; arr[2] = x + y; arr[6] = x - y;
		x = arr[3]; y = arr[7]; arr[3] = x + y; arr[7] = x - y;
		x = arr[8]; y = arr[12]; arr[8] = x + y; arr[12] = x - y;
		x = arr[9]; y = arr[13]; arr[9] = x + y; arr[13] = x - y;
		x = arr[10]; y = arr[14]; arr[10] = x + y; arr[14] = x - y;
		x = arr[11]; y = arr[15]; arr[11] = x + y; arr[15] = x - y;

		x = arr[0]; y = arr[2]; arr[0] = x + y; arr[2] = x - y;
		x = arr[1]; y = arr[3]; arr[1] = x + y; arr[3] = x - y;
		x = arr[4]; y = arr[6]; arr[4] = x + y; arr[6] = x - y;
		x = arr[5]; y = arr[7]; arr[5] = x + y; arr[7] = x - y;
		x = arr[8]; y = arr[10]; arr[8] = x + y; arr[10] = x - y;
		x = arr[9]; y = arr[11]; arr[9] = x + y; arr[11] = x - y;
		x = arr[12]; y = arr[14]; arr[12] = x + y; arr[14] = x - y;
		x = arr[13]; y = arr[15]; arr[13] = x + y; arr[15] = x - y;

		x = arr[0]; y = arr[1]; arr[0] = x + y; arr[1] = x - y;
		x = arr[2]; y = arr[3]; arr[2] = x + y; arr[3] = x - y;
		x = arr[4]; y = arr[5]; arr[4] = x + y; arr[5] = x - y;
		x = arr[6]; y = arr[7]; arr[6] = x + y; arr[7] = x - y;
		x = arr[8]; y = arr[9]; arr[8] = x + y; arr[9] = x - y;
		x = arr[10]; y = arr[11]; arr[10] = x + y; arr[11] = x - y;
		x = arr[12]; y = arr[13]; arr[12] = x + y; arr[13] = x - y;
		x = arr[14]; y = arr[15]; arr[14] = x + y; arr[15] = x - y;
	}

	private final double[] doubleBuffer = new double[16];
	private int k;
	private int L;
	private int tokenCharLen;

	/**
	 * Construct an LSHBinGenerator.
	 * @param k number of hash bits per bin ID
	 * @param L number of bin tables (number of bin IDs per vector)
	 */
	public LSHBinGenerator(int k, int L) {
		this.k = k;
		this.L = L;
		int numBits = 1;
		while ((1 << numBits) <= L) {
			numBits += 1;
		}
		numBits += k;
		tokenCharLen = numBits / 6;
		if ((numBits % 6) != 0) {
			tokenCharLen += 1;
		}
	}

	/**
	 * Generate a 16-bit dot product of the hash vector with a random family of 16 vectors.
	 */
	private int hash16DotProduct(int bucket, HashEntry[] vec, int hashcur) {
		for (int i = 0; i < 16; ++i) {
			doubleBuffer[i] = 0.0;
		}

		if (vec.length < VEC_SIZE_UPPER) {
			for (int i = 0; i < vec.length; ++i) {
				int rowNum = vec[i].getHash() ^ hashcur;
				rowNum = (rowNum * HASH_MULTIPLIER) + HASH_ADDEND;
				rowNum = (rowNum >>> 24) & 0x1f;
				int signPtr = rowNum * 16;
				for (int j = 0; j < 16; ++j) {
					if (hashSignTable[signPtr + j] == '+') {
						doubleBuffer[j] += vec[i].getCoeff();
					}
					else {
						doubleBuffer[j] -= vec[i].getCoeff();
					}
				}
			}
		}
		else {
			for (int i = 0; i < vec.length; ++i) {
				int rowNum = vec[i].getHash() ^ hashcur;
				rowNum = (rowNum * HASH_MULTIPLIER) + HASH_ADDEND;
				rowNum = (rowNum >>> 24) & 0x1f;
				if (rowNum < 0x10) {
					doubleBuffer[rowNum] += vec[i].getCoeff();
				}
				else {
					doubleBuffer[rowNum & 0xf] -= vec[i].getCoeff();
				}
			}
			hashFft16(doubleBuffer);
		}

		for (int i = 0; i < 16; ++i) {
			bucket <<= 1;
			if (doubleBuffer[i] > 0.0) {
				bucket |= 1;
			}
		}
		return bucket;
	}

	/**
	 * Generate L bin IDs for the given vector and return them as a space-separated
	 * string of Base64-encoded tokens suitable for full-text indexing.
	 *
	 * @param vec the LSH vector to generate bin IDs for
	 * @return space-separated bin token string (e.g. "Ab cD Ef")
	 */
	public String generateBinTokens(LSHVector vec) {
		HashEntry[] entries = vec.getEntries();
		int bucket = 0;
		int bucketcnt = 0;
		int hashbase = LSH_HASHBASE;

		StringBuilder sb = new StringBuilder();
		for (int i = 0; i < L; ++i) {
			int curid = i;
			int bitsleft = k;
			do {
				if (bucketcnt == 0) {
					hashbase = (hashbase * HASH_MULTIPLIER) + HASH_ADDEND;
					bucket = hash16DotProduct(bucket, entries, hashbase);
					bucketcnt += 16;
				}
				if (bucketcnt >= bitsleft) {
					curid <<= bitsleft;
					int mask = (1 << bitsleft) - 1;
					int val = bucket >>> (bucketcnt - bitsleft);
					curid |= (val & mask);
					bucketcnt -= bitsleft;
					bitsleft = 0;
				}
				else {
					curid <<= bucketcnt;
					int mask = (1 << bucketcnt) - 1;
					curid |= (bucket & mask);
					bitsleft -= bucketcnt;
					bucketcnt = 0;
				}
			}
			while (bitsleft > 0);

			if (i > 0) {
				sb.append(' ');
			}
			for (int j = 0; j < tokenCharLen; ++j) {
				sb.append(Base64Lite.encode[curid & 0x3f]);
				curid >>= 6;
			}
		}
		return sb.toString();
	}
}
