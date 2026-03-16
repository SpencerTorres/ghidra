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
import java.sql.Connection;
import java.sql.SQLException;
import java.util.*;

import org.apache.commons.dbcp2.BasicDataSource;

import ghidra.features.bsim.query.*;
import ghidra.features.bsim.query.BSimServerInfo.DBType;
import ghidra.features.bsim.query.FunctionDatabase.ConnectionType;
import ghidra.features.bsim.query.FunctionDatabase.Status;
import ghidra.util.Msg;

/**
 * Connection manager for ClickHouse BSim databases.
 * Manages a pool of JDBC connections, converting {@code clickhouse://host:port/db}
 * URLs to {@code jdbc:ch:http://host:port/db} for the ClickHouse JDBC driver.
 */
public class BSimClickHouseDBConnectionManager {

	private static final String DRIVER_CLASS_NAME = "com.clickhouse.jdbc.ClickHouseDriver";
	private static final int CONN_POOL_SIZE = 2;
	private static final int CONN_POOL_MAX_IDLE = 2;

	private static HashMap<BSimServerInfo, BSimClickHouseDataSource> dataSourceMap =
		new HashMap<>();
	private static boolean shutdownHookInstalled = false;

	/**
	 * Get an existing or new ClickHouse data source for the specified server info.
	 * @param serverInfo ClickHouse BSim DB info
	 * @return new or existing ClickHouse data source
	 * @throws IllegalArgumentException if serverInfo is not a clickhouse type
	 */
	public static synchronized BSimClickHouseDataSource getDataSource(
			BSimServerInfo serverInfo) {
		if (serverInfo.getDBType() != DBType.clickhouse) {
			throw new IllegalArgumentException("expected clickhouse info");
		}
		enableShutdownHook();
		return dataSourceMap.computeIfAbsent(serverInfo,
			info -> new BSimClickHouseDataSource(info));
	}

	@Deprecated
	public static BSimClickHouseDataSource getDataSource(URL clickhouseUrl) {
		return getDataSource(new BSimServerInfo(clickhouseUrl));
	}

	public static synchronized BSimClickHouseDataSource getDataSourceIfExists(
			BSimServerInfo serverInfo) {
		return dataSourceMap.get(serverInfo);
	}

	private static synchronized boolean remove(BSimServerInfo serverInfo, boolean force) {
		BSimClickHouseDataSource ds = dataSourceMap.get(serverInfo);
		if (ds == null) {
			return true;
		}
		int n = ds.bds.getNumActive();
		if (n != 0 && !force) {
			Msg.error(BSimClickHouseDBConnectionManager.class,
				"Unable to remove data source which has " + n + " active connections");
			return false;
		}
		ds.close();
		dataSourceMap.remove(serverInfo);
		return true;
	}

	private static synchronized void enableShutdownHook() {
		if (shutdownHookInstalled) {
			return;
		}
		Runtime.getRuntime().addShutdownHook(new Thread() {
			@Override
			public void run() {
				for (BSimClickHouseDataSource ds : dataSourceMap.values()) {
					int activeConnections = ds.getActiveConnections();
					if (activeConnections != 0) {
						Msg.error(BSimClickHouseDBConnectionManager.class,
							activeConnections +
								" BSim active ClickHouse connections were not properly closed: " +
								ds.serverInfo);
					}
					ds.close();
				}
				dataSourceMap.clear();
			}
		});
		shutdownHookInstalled = true;
	}

	/**
	 * {@link BSimClickHouseDataSource} provides a pooled DB data source for a
	 * ClickHouse BSim database.
	 */
	public static class BSimClickHouseDataSource implements BSimJDBCDataSource {

		private final BSimServerInfo serverInfo;
		private boolean successfulConnection = false;
		private BasicDataSource bds = new BasicDataSource();
		private BSimDBConnectTaskManager taskManager;

		private BSimClickHouseDataSource(BSimServerInfo serverInfo) {
			this.serverInfo = serverInfo;
			this.taskManager = new BSimDBConnectTaskManager(serverInfo);
		}

		@Override
		public BSimServerInfo getServerInfo() {
			return serverInfo;
		}

		@Override
		public void dispose() {
			BSimClickHouseDBConnectionManager.remove(serverInfo, true);
		}

		private void close() {
			try {
				bds.close();
			}
			catch (SQLException e) {
				// ignore
			}
		}

		@Override
		public Status getStatus() {
			if (bds.isClosed()) {
				return Status.Unconnected;
			}
			if (successfulConnection) {
				return Status.Ready;
			}
			return Status.Error;
		}

		@Override
		public int getActiveConnections() {
			return bds.getNumActive();
		}

		@Override
		public int getIdleConnections() {
			return bds.getNumIdle();
		}

		/**
		 * Build the JDBC URL for ClickHouse.
		 * Converts clickhouse://host:port/dbname to jdbc:ch:http://host:port/dbname
		 * @return JDBC URL string
		 */
		private String getJdbcUrl() {
			String host = serverInfo.getServerName();
			int port = serverInfo.getPort();
			if (port <= 0) {
				port = BSimServerInfo.DEFAULT_CLICKHOUSE_PORT;
			}
			String dbName = serverInfo.getDBName();
			return "jdbc:ch:http://" + host + ":" + port + "/" + dbName;
		}

		private void setDefaultProperties() {
			bds.setDriverClassName(DRIVER_CLASS_NAME);
			bds.setUrl(getJdbcUrl());

			// ClickHouse default user is "default", not the OS username
			if (serverInfo.hasDefaultLogin()) {
				bds.setUsername("default");
			}
			else {
				bds.setUsername(serverInfo.getUserName());
			}

			// ClickHouse needs empty string for no-password, not null
			if (serverInfo.hasPassword()) {
				String userInfo = serverInfo.getUserInfo();
				bds.setPassword(userInfo.substring(userInfo.indexOf(':') + 1));
			}
			else {
				bds.setPassword("");
			}

			bds.setInitialSize(CONN_POOL_SIZE);
			bds.setMaxIdle(CONN_POOL_MAX_IDLE);
			bds.setMaxTotal(4);

			// Validate connections
			bds.setValidationQuery("SELECT 1");
			bds.setTestOnBorrow(true);

			// Enable automatic FINAL for ReplacingMergeTree SELECTs.
			// This ensures all reads return deduplicated results without
			// modifying any SQL query strings. Requires ClickHouse 23.2+.
			bds.setConnectionInitSqls(
				java.util.Collections.singletonList("SET final = 1"));
		}

		@Override
		public synchronized Connection getConnection() throws SQLException {
			if (successfulConnection) {
				if (bds.isClosed()) {
					bds.restart();
				}
				return bds.getConnection();
			}

			setDefaultProperties();

			return taskManager.getConnection(() -> connect());
		}

		@Override
		public ConnectionType getConnectionType() {
			return ConnectionType.Unencrypted_No_Authentication;
		}

		@Override
		public boolean equals(Object obj) {
			if (obj instanceof BSimClickHouseDataSource ds) {
				return bds.getUrl().equals(ds.bds.getUrl());
			}
			return false;
		}

		@Override
		public int hashCode() {
			return bds.getUrl().hashCode();
		}

		private Connection connect() throws SQLException {
			if (bds.isClosed()) {
				bds.restart();
			}
			Connection c = bds.getConnection();
			successfulConnection = true;
			return c;
		}
	}
}
