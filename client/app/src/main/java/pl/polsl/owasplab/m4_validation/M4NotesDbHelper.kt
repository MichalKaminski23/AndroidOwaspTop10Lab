package pl.polsl.owasplab.m4_validation

import android.content.ContentValues
import android.content.Context
import android.database.Cursor
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import android.database.sqlite.SQLiteQueryBuilder

// M4: Lokalna baza SQLite do demonstracji SQL Injection vs zapytań parametryzowanych
class M4NotesDbHelper(context: Context) : SQLiteOpenHelper(context, DB_NAME, null, DB_VERSION) {

    companion object {
        private const val DB_NAME = "m4_notes_lab.db"
        private const val DB_VERSION = 1
        const val TABLE_NOTES = "notes"
        private const val COL_ID = "id"
        private const val COL_OWNER = "owner"
        private const val COL_TITLE = "title"
        private const val COL_CONTENT = "content"
        private const val COL_IS_PRIVATE = "is_private"
        private const val COL_SECRET_FLAG = "secret_flag"
    }

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS $TABLE_NOTES (
                $COL_ID INTEGER PRIMARY KEY AUTOINCREMENT,
                $COL_OWNER TEXT NOT NULL,
                $COL_TITLE TEXT NOT NULL,
                $COL_CONTENT TEXT NOT NULL,
                $COL_IS_PRIVATE INTEGER NOT NULL,
                $COL_SECRET_FLAG TEXT
            )
            """.trimIndent(),
        )
        seedInitialRows(db)
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        db.execSQL("DROP TABLE IF EXISTS $TABLE_NOTES")
        onCreate(db)
    }

    fun ensureSeeded() {
        val db = writableDatabase
        db.rawQuery("SELECT COUNT(*) FROM $TABLE_NOTES", null).use { cursor ->
            if (cursor.moveToFirst() && cursor.getInt(0) == 0) {
                seedInitialRows(db)
            }
        }
    }

    private fun seedInitialRows(db: SQLiteDatabase) {
        insertNote(
            db = db,
            owner = "janek",
            title = "Notatka z laboratorium",
            content = "Analiza podatności walidacji wejścia/wyjścia w Androidzie.",
            isPrivate = 0,
            secretFlag = null,
        )
        insertNote(
            db = db,
            owner = "janek",
            title = "Lista kontrolna OWASP M4",
            content = "Zweryfikować SQLite rawQuery, konfigurację WebView oraz IntentSanitizer.",
            isPrivate = 0,
            secretFlag = null,
        )
        insertNote(
            db = db,
            owner = "admin",
            title = "Klucz awaryjny bazy (TAJNE)",
            content = "Poświadczenia serwisowe klastra produkcyjnego.",
            isPrivate = 1,
            secretFlag = "FLAG{M4_SQLI_PRIVATE_ROW_DUMPED}",
        )
        insertNote(
            db = db,
            owner = "admin",
            title = "Rachunek rezerwowy zarządu (TAJNE)",
            content = "Konto rozliczeniowe działu bezpieczeństwa.",
            isPrivate = 1,
            secretFlag = "PL88 1020 4050 0000 9911 2233",
        )
    }

    private fun insertNote(
        db: SQLiteDatabase,
        owner: String,
        title: String,
        content: String,
        isPrivate: Int,
        secretFlag: String?,
    ) {
        val values = ContentValues().apply {
            put(COL_OWNER, owner)
            put(COL_TITLE, title)
            put(COL_CONTENT, content)
            put(COL_IS_PRIVATE, isPrivate)
            if (secretFlag != null) {
                put(COL_SECRET_FLAG, secretFlag)
            } else {
                putNull(COL_SECRET_FLAG)
            }
        }
        db.insert(TABLE_NOTES, null, values)
    }

    // Podatne zapytanie: bezpośrednia konkatenacja danych wejściowych użytkownika
    fun queryNotesUnsafe(rawOwnerInput: String): Pair<String, List<SqlNoteRecord>> {
        ensureSeeded()
        val sql =
            "SELECT $COL_ID, $COL_OWNER, $COL_TITLE, $COL_CONTENT, $COL_IS_PRIVATE, $COL_SECRET_FLAG " +
                    "FROM $TABLE_NOTES WHERE $COL_IS_PRIVATE = 0 AND $COL_OWNER = '$rawOwnerInput'"
        val records = mutableListOf<SqlNoteRecord>()
        readableDatabase.rawQuery(sql, null).use { cursor ->
            while (cursor.moveToNext()) {
                records.add(readRow(cursor))
            }
        }
        return sql to records
    }

    // Bezpieczne zapytanie: tryb ścisły SQLiteQueryBuilder + bindowane parametry '?'
    fun queryNotesSafe(validatedOwner: String): List<SqlNoteRecord> {
        ensureSeeded()
        val qb = SQLiteQueryBuilder().apply {
            tables = TABLE_NOTES
            isStrict = true
        }
        val projection = arrayOf(
            COL_ID,
            COL_OWNER,
            COL_TITLE,
            COL_CONTENT,
            COL_IS_PRIVATE,
            COL_SECRET_FLAG,
        )
        val records = mutableListOf<SqlNoteRecord>()
        qb.query(
            readableDatabase,
            projection,
            "$COL_IS_PRIVATE = 0 AND $COL_OWNER = ?",
            arrayOf(validatedOwner),
            null,
            null,
            "$COL_ID ASC",
        ).use { cursor ->
            while (cursor.moveToNext()) {
                records.add(readRow(cursor))
            }
        }
        return records
    }

    private fun readRow(cursor: Cursor): SqlNoteRecord = SqlNoteRecord(
        id = cursor.getInt(0),
        owner = cursor.getString(1),
        title = cursor.getString(2),
        content = cursor.getString(3),
        isPrivate = cursor.getInt(4) == 1,
        secretFlag = if (cursor.isNull(5)) null else cursor.getString(5),
    )
}
