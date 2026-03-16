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

import java.io.IOException;
import java.net.*;

/**
 * Dummy stream handler so that {@code java.net.URL} can parse "clickhouse://" URLs
 * without throwing {@link MalformedURLException}.
 * <p>
 * Java's URL class discovers this handler via the {@code java.protocol.handler.pkgs}
 * system property. The parent package {@code ghidra.features.bsim.query} is already
 * registered by the PostgreSQL handler, so this class is found automatically at
 * {@code ghidra.features.bsim.query.clickhouse.Handler}.
 * <p>
 * No actual connections are opened through this handler — real connections go through
 * the ClickHouse JDBC driver via {@link BSimClickHouseDBConnectionManager}.
 */
public class Handler extends URLStreamHandler {

	@Override
	protected URLConnection openConnection(URL u) throws IOException {
		throw new IOException("Trying to open connection with dummy handler");
	}
}
