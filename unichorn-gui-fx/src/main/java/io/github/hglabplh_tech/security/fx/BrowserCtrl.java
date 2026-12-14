package io.github.hglabplh_tech.security.fx;

import iaik.utils.Util;
import iaik.x509.X509Certificate;
import javafx.event.ActionEvent;
import javafx.fxml.FXML;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.*;

import java.io.IOException;
import java.util.UUID;


public class BrowserCtrl implements ControllerInit {

    @FXML private ProgressBar progress;
    @FXML private TabPane browserPane;
    @Override
    public Scene init() {
        return null;
    }

    public void setTabContent(Tab tab) throws IOException {
        Parent parent = SecHarry.loadFXML("browserTab", SecHarry.CSS.UNICHORN);
        tab.setContent(parent);
    }

    @FXML
    public void addtab(ActionEvent event) throws IOException {
        TabPane.TabClosingPolicy policy = TabPane.TabClosingPolicy.SELECTED_TAB;
        Tab newTab = new Tab();
        String id = UUID.randomUUID().toString();
        newTab.setId(id);
        newTab.setClosable(true);
        newTab.setText("search tab");
        setTabContent(newTab);
        browserPane.getTabs().add(newTab);
    }


}
