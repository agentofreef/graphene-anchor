package local.grapheneanchor.phone

import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteDatabaseCorruptException
import android.database.sqlite.SQLiteStatement
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.File
import java.security.KeyStore
import java.security.SecureRandom
import java.util.HexFormat
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

private const val KEYSTORE = "AndroidKeyStore"
private const val KEY_SIZE = 32
private const val IV_SIZE = 12
private const val WRAPPED_SIZE = IV_SIZE + KEY_SIZE + 16

internal class VolumeStore private constructor(
    private val database: SQLiteDatabase,
    private val update: SQLiteStatement,
    override val finalizeCreation: (() -> Unit)?
) : PageStore {
    companion object {
        fun serve(
            directory: File,
            protocol: PhoneProtocol,
            checkActive: () -> Unit,
            action: (PageStore, ByteArray) -> Unit
        ) {
            val volumeId = protocol.workspaceId
            val alias = "ga02.volume." + HexFormat.of().formatHex(volumeId)
            val folder = File(directory, alias)
            val file = File(folder, "metadata.db")
            val keys = KeyStore.getInstance(KEYSTORE).apply { load(null) }
            checkActive()
            val creation = when (protocol.permission) {
                Permission.CREATE -> PendingCreation(keys, alias, file)
                Permission.OPEN -> {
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
                val binding = "GA02/key".toByteArray() + volumeId
                SQLiteDatabase.openDatabase(file, options).use { database ->
                    val wrapped = creation?.prepare(database, binding, checkActive) ?: loadWrapped(database)
                    try {
                        val sql = "INSERT OR REPLACE INTO pages(page, slot, nonce, tag) VALUES (?, ?, ?, ?)"
                        database.compileStatement(sql).use { update ->
                            val commit = creation?.let { pending -> { pending.commit(database, wrapped) } }
                            val store = VolumeStore(database, update, commit)
                            val dataKey = unwrap(keys, alias, wrapped, binding, checkActive)
                            try {
                                check(dataKey.size == KEY_SIZE)
                                checkActive()
                                action(store, dataKey)
                            } finally {
                                dataKey.fill(0)
                            }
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
        private val file: File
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
                database.execSQL(
                    "CREATE TABLE pages(page INTEGER PRIMARY KEY, slot INTEGER NOT NULL CHECK(slot IN (1, 2)), " +
                        "nonce BLOB NOT NULL CHECK(length(nonce) = 12), tag BLOB NOT NULL CHECK(length(tag) = 16))"
                )
                checkActive()
                database.setTransactionSuccessful()
            } finally {
                database.endTransaction()
            }
            return wrapped
        }

        fun commit(database: SQLiteDatabase, wrapped: ByteArray) {
            check(!committed && !database.inTransaction())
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
        } finally {
            update.clearBindings()
        }
    }

    override fun flush() {
        if (!database.inTransaction()) return
        database.setTransactionSuccessful()
        database.endTransaction()
    }
}
