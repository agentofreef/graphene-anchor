package local.grapheneanchor.phone

import android.database.Cursor
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteDatabaseCorruptException
import android.database.sqlite.SQLiteStatement
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.File
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

private const val KEYSTORE = "AndroidKeyStore"
private const val KEY_SIZE = 32
private const val IV_SIZE = 12
internal const val WRAPPED_SIZE = IV_SIZE + KEY_SIZE + 16

internal object PageAllocation {
    private const val GROUP_COUNT = (VOLUME_PAGE_COUNT + Long.SIZE_BITS - 1) / Long.SIZE_BITS
    const val MARK = "UPDATE allocation SET mask = mask | ? WHERE bucket = ?"

    fun group(page: Int) = page / Long.SIZE_BITS
    fun bit(page: Int) = 1L shl (page % Long.SIZE_BITS)

    fun create(database: SQLiteDatabase) {
        database.execSQL(
            "CREATE TABLE allocation(bucket INTEGER PRIMARY KEY CHECK(bucket >= 0 AND bucket < $GROUP_COUNT), " +
                "mask INTEGER NOT NULL)"
        )
        database.execSQL(
            "INSERT INTO allocation(bucket, mask) WITH RECURSIVE buckets(number) AS " +
                "(SELECT 0 UNION ALL SELECT number + 1 FROM buckets WHERE number + 1 < $GROUP_COUNT) " +
                "SELECT number, 0 FROM buckets"
        )
    }

    fun checkExisting(database: SQLiteDatabase) {
        val sql = "SELECT COUNT(*), COUNT(NULLIF(mask, 0)), EXISTS(SELECT 1 FROM pages) FROM allocation"
        database.rawQuery(sql, null).use { cursor ->
            check(cursor.moveToFirst() && cursor.getLong(0) == GROUP_COUNT.toLong())
            check(cursor.getLong(1) > 0 && cursor.getInt(2) == 1)
        }
    }

    fun checkRange(database: SQLiteDatabase, first: Int, records: Array<PageRecord?>) {
        val start = group(first)
        val end = group(first + records.lastIndex)
        val sql = "SELECT bucket, mask FROM allocation WHERE bucket BETWEEN ? AND ? ORDER BY bucket"
        database.rawQuery(sql, arrayOf(start.toString(), end.toString())).use { cursor ->
            val masks = LongArray(end - start + 1) { index ->
                check(cursor.moveToNext() && cursor.getLong(0) == (start + index).toLong())
                check(cursor.getType(1) == Cursor.FIELD_TYPE_INTEGER)
                cursor.getLong(1)
            }
            check(!cursor.moveToNext())
            verify(first, records, masks)
        }
    }

    fun verify(first: Int, records: Array<PageRecord?>, masks: LongArray) {
        check(masks.size == group(first + records.lastIndex) - group(first) + 1)
        for (index in records.indices) {
            val page = first + index
            val allocated = masks[group(page) - group(first)] and bit(page) != 0L
            check(allocated == (records[index] != null))
        }
    }
}

internal class VolumeStore private constructor(
    private val database: SQLiteDatabase,
    private val update: SQLiteStatement,
    private val allocation: SQLiteStatement?,
    override val finalizeCreation: (() -> Unit)?
) : PageStore {
    companion object {
        fun serve(
            directory: File,
            protocol: PhoneProtocol,
            checkActive: () -> Unit,
            action: (PageStore, ByteArray) -> Unit
        ) {
            val format = protocol.permission.volumeFormat
            require(format == VolumeFormat.GA02 || format == VolumeFormat.GA04)
            withVolume(directory, protocol, checkActive) { database, commit, dataKey ->
                val sql = "INSERT OR REPLACE INTO pages(page, slot, nonce, tag) VALUES (?, ?, ?, ?)"
                database.compileStatement(sql).use { update ->
                    val allocation = if (format == VolumeFormat.GA04) database.compileStatement(PageAllocation.MARK) else null
                    allocation.use {
                        checkActive()
                        action(VolumeStore(database, update, allocation, commit), dataKey)
                    }
                }
            }
        }

        fun serveSession(
            directory: File,
            protocol: PhoneProtocol,
            checkActive: () -> Unit,
            action: (ByteArray, (() -> Unit)?) -> Unit
        ) {
            require(protocol.permission.volumeFormat == VolumeFormat.GA05)
            withVolume(directory, protocol, checkActive) { _, commit, dataKey -> action(dataKey, commit) }
        }

        // Backup approvals must never enter withVolume, including its unwrap and creation paths.
        fun backupReceipt(
            directory: File, backup: BackupManifest, signer: PrivateKey,
            checkActive: () -> Unit, deliver: (ByteArray) -> Unit
        ) {
            checkActive()
            val file = File(File(directory.canonicalFile, backup.alias), "metadata.db")
            check(file.isFile && file.length() > 0 && file.canonicalFile == file.absoluteFile)
            // GA05 commits with DELETE journaling. Never attempt crash recovery during backup.
            for (suffix in listOf("-journal", "-wal", "-shm")) {
                check(Files.notExists(file.toPath().resolveSibling(file.name + suffix), NOFOLLOW_LINKS))
            }
            val options = SQLiteDatabase.OpenParams.Builder()
                .setOpenFlags(SQLiteDatabase.OPEN_READONLY)
                .setErrorHandler { throw SQLiteDatabaseCorruptException("Invalid volume metadata") }
                .build()
            val wrapped = SQLiteDatabase.openDatabase(file, options).use { database ->
                check(database.isReadOnly)
                // GA02/GA04 records have a pages table. A view is not a committed GA05 table.
                val schema = "SELECT type, name FROM sqlite_master WHERE name IN ('volume', 'pages', 'allocation')"
                database.rawQuery(schema, null).use { cursor ->
                    check(cursor.count == 1 && cursor.moveToFirst())
                    check(cursor.getString(0) == "table" && cursor.getString(1) == "volume")
                }
                database.rawQuery("SELECT id, wrapped FROM volume LIMIT 2", null).use { cursor ->
                    check(cursor.count == 1 && cursor.moveToFirst())
                    check(cursor.getType(0) == Cursor.FIELD_TYPE_INTEGER && cursor.getLong(0) == 1L)
                    check(cursor.getType(1) == Cursor.FIELD_TYPE_BLOB)
                    cursor.getBlob(1)
                }
            }
            try {
                backup.withReceipt(wrapped, {
                    val keys = KeyStore.getInstance(KEYSTORE).apply { load(null) }
                    check(keys.containsAlias(backup.alias))
                    val root = keys.getKey(backup.alias, null) as SecretKey
                    check(root.algorithm == KeyProperties.KEY_ALGORITHM_AES && root.format == null)
                    root
                }, signer, checkActive, deliver)
            } finally {
                wrapped.fill(0)
            }
        }

        private fun withVolume(
            directory: File,
            protocol: PhoneProtocol,
            checkActive: () -> Unit,
            action: (SQLiteDatabase, (() -> Unit)?, ByteArray) -> Unit
        ) {
            val volumeId = protocol.workspaceId
            val format = requireNotNull(protocol.permission.volumeFormat)
            val alias = format.alias(volumeId)
            val folder = File(directory, alias)
            val file = File(folder, "metadata.db")
            val keys = KeyStore.getInstance(KEYSTORE).apply { load(null) }
            checkActive()
            val creation = when {
                protocol.permission.createsVolume -> PendingCreation(keys, alias, file, format)
                protocol.permission.opensVolume -> {
                    check(keys.containsAlias(alias) && file.isFile && file.length() > 0)
                    null
                }
                else -> error("Not a disk session")
            }
            creation.use {
                val flags = if (creation == null) SQLiteDatabase.OPEN_READWRITE else SQLiteDatabase.CREATE_IF_NECESSARY
                val options = SQLiteDatabase.OpenParams.Builder()
                    .setOpenFlags(flags)
                    .setJournalMode(SQLiteDatabase.JOURNAL_MODE_DELETE)
                    .setSynchronousMode(SQLiteDatabase.SYNC_MODE_FULL)
                    .setErrorHandler { throw SQLiteDatabaseCorruptException("Invalid volume metadata") }
                    .build()
                val binding = format.binding(volumeId)
                SQLiteDatabase.openDatabase(file, options).use { database ->
                    if (format == VolumeFormat.GA04 && creation == null) PageAllocation.checkExisting(database)
                    val wrapped = creation?.prepare(database, binding, checkActive) ?: loadWrapped(database)
                    try {
                        val commit = creation?.let { pending -> { pending.commit(database, wrapped) } }
                        val dataKey = unwrap(keys, alias, wrapped, binding, checkActive)
                        try {
                            check(dataKey.size == KEY_SIZE)
                            checkActive()
                            action(database, commit, dataKey)
                        } finally {
                            dataKey.fill(0)
                        }
                    } finally {
                        wrapped.fill(0)
                        if (database.inTransaction()) database.endTransaction()
                    }
                }
            }
        }

        private fun unwrap(
            keys: KeyStore, alias: String, wrapped: ByteArray, binding: ByteArray, checkActive: () -> Unit
        ): ByteArray {
            check(wrapped.size == WRAPPED_SIZE)
            val root = keys.getKey(alias, null) as SecretKey
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            checkActive()
            cipher.init(Cipher.DECRYPT_MODE, root, GCMParameterSpec(128, wrapped, 0, IV_SIZE))
            cipher.updateAAD(binding)
            checkActive()
            return cipher.doFinal(wrapped, IV_SIZE, wrapped.size - IV_SIZE)
        }

        private fun loadWrapped(database: SQLiteDatabase): ByteArray {
            return database.rawQuery("SELECT wrapped FROM volume WHERE id = 1", null).use { cursor ->
                check(cursor.moveToFirst())
                cursor.getBlob(0)
            }
        }
    }

    private class PendingCreation(
        private val keys: KeyStore,
        private val alias: String,
        private val file: File,
        private val format: VolumeFormat
    ) : AutoCloseable {
        private val folder = checkNotNull(file.parentFile)
        private var generated = false
        private var committed = false

        init {
            check(!keys.containsAlias(alias) && folder.mkdir())
        }

        fun prepare(database: SQLiteDatabase, binding: ByteArray, checkActive: () -> Unit): ByteArray {
            val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setUnlockedDeviceRequired(true)
                .build()
            checkActive()
            val root = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE).run {
                init(spec)
                generateKey()
            }
            generated = true
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            checkActive()
            cipher.init(Cipher.ENCRYPT_MODE, root)
            cipher.updateAAD(binding)
            check(cipher.iv.size == IV_SIZE)
            val dataKey = ByteArray(KEY_SIZE)
            val wrapped = try {
                SecureRandom().nextBytes(dataKey)
                checkActive()
                cipher.iv + cipher.doFinal(dataKey)
            } finally {
                dataKey.fill(0)
            }
            database.beginTransaction()
            try {
                database.execSQL("CREATE TABLE volume(id INTEGER PRIMARY KEY CHECK(id = 1), wrapped BLOB NOT NULL)")
                if (format != VolumeFormat.GA05) {
                    database.execSQL(
                        "CREATE TABLE pages(page INTEGER PRIMARY KEY, slot INTEGER NOT NULL CHECK(slot IN (1, 2)), " +
                            "nonce BLOB NOT NULL CHECK(length(nonce) = 12), tag BLOB NOT NULL CHECK(length(tag) = 16))"
                    )
                    if (format == VolumeFormat.GA04) PageAllocation.create(database)
                }
                checkActive()
                database.setTransactionSuccessful()
            } finally {
                database.endTransaction()
            }
            return wrapped
        }

        fun commit(database: SQLiteDatabase, wrapped: ByteArray) {
            check(!committed && !database.inTransaction())
            if (format == VolumeFormat.GA04) PageAllocation.checkExisting(database)
            database.execSQL("INSERT INTO volume(id, wrapped) VALUES (1, ?)", arrayOf(wrapped))
            committed = true
        }

        override fun close() {
            if (committed) return
            try {
                if (generated) keys.deleteEntry(alias)
            } finally {
                SQLiteDatabase.deleteDatabase(file)
                check(folder.delete())
            }
        }
    }

    override fun load(first: Int, count: Int): Array<PageRecord?> {
        val result = arrayOfNulls<PageRecord>(count)
        val sql = "SELECT page, slot, nonce, tag FROM pages WHERE page BETWEEN ? AND ?"
        database.rawQuery(sql, arrayOf(first.toString(), (first + count - 1).toString())).use { cursor ->
            while (cursor.moveToNext()) {
                val index = cursor.getInt(0) - first
                result[index] = PageRecord(cursor.getInt(1), cursor.getBlob(2), cursor.getBlob(3))
            }
        }
        if (allocation != null) PageAllocation.checkRange(database, first, result)
        return result
    }

    override fun stage(page: Int, record: PageRecord) {
        if (!database.inTransaction()) database.beginTransaction()
        try {
            update.bindLong(1, page.toLong())
            update.bindLong(2, record.slot.toLong())
            update.bindBlob(3, record.nonce)
            update.bindBlob(4, record.tag)
            update.execute()
            if (allocation != null) {
                allocation.bindLong(1, PageAllocation.bit(page))
                allocation.bindLong(2, PageAllocation.group(page).toLong())
                check(allocation.executeUpdateDelete() == 1)
            }
        } finally {
            update.clearBindings()
            allocation?.clearBindings()
        }
    }

    override fun flush() {
        if (!database.inTransaction()) return
        database.setTransactionSuccessful()
        database.endTransaction()
    }
}
