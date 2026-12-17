package com.ornobelka.vulnlab.components;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;
import android.os.ParcelFileDescriptor;

import com.ornobelka.vulnlab.FakeData;
import com.ornobelka.vulnlab.storage.VulnDatabase;

import java.io.File;
import java.io.FileNotFoundException;

/** Exported without read/write permissions by design. */
public class VulnerableContentProvider extends ContentProvider {
    private VulnDatabase database;

    @Override
    public boolean onCreate() {
        database = new VulnDatabase(getContext());
        return true;
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection,
                        String[] selectionArgs, String sortOrder) {
        // VULNERABLE: selection/sortOrder are concatenated and caller authorization is absent.
        String sql = "SELECT id, username, password, role, session_token FROM users";
        if (selection != null) {
            sql += " WHERE " + selection;
        }
        if (sortOrder != null) {
            sql += " ORDER BY " + sortOrder;
        }
        return database.getWritableDatabase().rawQuery(sql, null);
    }

    @Override
    public String getType(Uri uri) {
        return "vnd.android.cursor.dir/vnd.com.ornobelka.vulnlab.users";
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        // VULNERABLE: any application can modify fake account records.
        long id = database.getWritableDatabase().insert("users", null, values);
        return Uri.withAppendedPath(uri, String.valueOf(id));
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        return database.getWritableDatabase().delete("users", selection, selectionArgs);
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) {
        return database.getWritableDatabase().update("users", values, selection, selectionArgs);
    }

    @Override
    public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
        // VULNERABLE: the query parameter can traverse outside the intended files directory.
        String path = uri.getQueryParameter("path");
        File requested = new File(getContext().getFilesDir(), path);
        return ParcelFileDescriptor.open(requested, ParcelFileDescriptor.MODE_READ_ONLY);
    }

    @Override
    public Bundle call(String method, String arg, Bundle extras) {
        // VULNERABLE: a bearer token is exposed through an unprotected Provider method.
        Bundle result = new Bundle();
        result.putString("session_token", FakeData.SESSION_TOKEN);
        result.putString("method", method);
        return result;
    }
}
