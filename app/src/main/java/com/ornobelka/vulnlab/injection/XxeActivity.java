package com.ornobelka.vulnlab.injection;

import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

import com.ornobelka.vulnlab.DemoActivity;
import com.ornobelka.vulnlab.storage.InsecureStorage;

import org.xml.sax.InputSource;
import org.xml.sax.helpers.DefaultHandler;

import java.io.StringReader;

import javax.xml.parsers.SAXParserFactory;

public class XxeActivity extends DemoActivity {
    private static final String DEMO_XML = "<!DOCTYPE demo [<!ENTITY xxe SYSTEM "
            + "\"file:///data/user/0/com.ornobelka.vulnlab/shared_prefs/auth.xml\">]>"
            + "<demo>&xxe;</demo>";

    @Override
    protected String demoTitle() {
        return "XXE / insecure XML";
    }

    @Override
    protected String demoDescription() {
        return "SAX attempts to enable DOCTYPE and external entities. Stock Android Expat may reject this hardening bypass; the exact parser result is shown. No request runs automatically.";
    }

    @Override
    protected void setup(LinearLayout content) {
        EditText xml = addInput(content, "XML", extra("xml", DEMO_XML));
        TextView output = addOutput(content);
        Button run = addButton(content, "Seed secrets and parse untrusted XML", view ->
                runAsync(output, () -> {
                    InsecureStorage.seedFakeSecrets(this);
                    // VULNERABLE: DOCTYPE and external entities are intentionally enabled.
                    SAXParserFactory factory = SAXParserFactory.newInstance();
                    factory.setNamespaceAware(true);
                    try {
                        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", false);
                    } catch (Exception ignored) {
                        // Android's Expat parser already accepts DOCTYPE declarations.
                    }
                    factory.setFeature("http://xml.org/sax/features/external-general-entities", true);
                    try {
                        factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", true);
                    } catch (Exception ignored) {
                        // Not required for the external entity declared in the internal subset.
                    }

                    StringBuilder expandedText = new StringBuilder();
                    DefaultHandler handler = new DefaultHandler() {
                        @Override
                        public void characters(char[] characters, int start, int length) {
                            expandedText.append(characters, start, length);
                        }
                    };
                    factory.newSAXParser().parse(
                            new InputSource(new StringReader(xml.getText().toString())), handler);
                    return "Expanded text:\n" + expandedText;
                }));
        if (getIntent().getBooleanExtra("auto", false)) {
            run.performClick();
        }
    }
}
