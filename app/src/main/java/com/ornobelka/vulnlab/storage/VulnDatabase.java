package com.ornobelka.vulnlab.storage;

import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.database.sqlite.SQLiteOpenHelper;

import com.ornobelka.vulnlab.FakeData;

public class VulnDatabase extends SQLiteOpenHelper {
    public static final String DATABASE_NAME = "users.db";

    public VulnDatabase(Context context) {
        super(context, DATABASE_NAME, null, 1);
    }

    @Override
    public void onCreate(SQLiteDatabase database) {
        // VULNERABLE: plaintext passwords and bearer tokens in an included-in-backup DB.
        database.execSQL("CREATE TABLE users ("
                + "id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT, session_token TEXT)");
        insertUser(database, 1, FakeData.USERNAME, FakeData.PASSWORD, "admin", FakeData.SESSION_TOKEN);
        insertUser(database, 2, "alice", "AliceDemo123!", "user", "ALICE_TRAINING_TOKEN_NOT_REAL");
        insertUser(database, 3, "bob", "BobDemo123!", "user", "BOB_TRAINING_TOKEN_NOT_REAL");
    }

    @Override
    public void onUpgrade(SQLiteDatabase database, int oldVersion, int newVersion) {
        // Version 1 is the only schema in this test fixture.
    }

    private static void insertUser(SQLiteDatabase database, int id, String username,
                                   String password, String role, String token) {
        ContentValues values = new ContentValues();
        values.put("id", id);
        values.put("username", username);
        values.put("password", password);
        values.put("role", role);
        values.put("session_token", token);
        database.insert("users", null, values);
    }

    public Cursor injectableLogin(String username, String password) {
        // VULNERABLE: both values are concatenated directly into SQL.
        String sql = "SELECT id, username, password, role, session_token FROM users WHERE username = '"
                + username + "' AND password = '" + password + "'";
        return getWritableDatabase().rawQuery(sql, null);
    }

    public Cursor userById(String id) {
        // VULNERABLE: numeric ID is also concatenated, providing a second SQLi sink.
        return getWritableDatabase().rawQuery(
                "SELECT id, username, password, role, session_token FROM users WHERE id = " + id, null);
    }

    public Cursor allUsers() {
        return getWritableDatabase().rawQuery(
                "SELECT id, username, password, role, session_token FROM users", null);
    }
}
