import React from "react";
import ReactDOM from "react-dom/client";
import { ConfigProvider, theme } from "antd";
import zhCN from "antd/locale/zh_CN";
import App from "./App";
import "./styles.css";
import "./cyber-theme.css";

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <ConfigProvider
      locale={zhCN}
      theme={{
        algorithm: theme.darkAlgorithm,
        token: {
          colorPrimary: "#2ef2c4",
          colorInfo: "#38bdf8",
          colorSuccess: "#22d399",
          colorWarning: "#ffb020",
          colorError: "#ff4d6a",
          colorBgBase: "#050d1a",
          colorBgContainer: "#0a172b",
          colorBgElevated: "#0e1f38",
          colorBgLayout: "#040b16",
          colorBorder: "rgba(56, 189, 248, 0.22)",
          colorBorderSecondary: "rgba(56, 189, 248, 0.12)",
          colorText: "#eaf4ff",
          colorTextSecondary: "#8aa5c4",
          colorTextPlaceholder: "#5a7696",
          borderRadius: 10,
          fontFamily: "'Inter', 'Segoe UI', 'Microsoft YaHei UI', system-ui, sans-serif",
        },
        components: {
          Card: {
            colorBgContainer: "rgba(10, 23, 43, 0.88)",
            colorBorderSecondary: "rgba(56, 189, 248, 0.14)",
          },
          Table: {
            colorBgContainer: "transparent",
            headerBg: "rgba(13, 30, 56, 0.92)",
            headerColor: "#8eb2d9",
            rowHoverBg: "rgba(56, 189, 248, 0.08)",
            borderColor: "rgba(56, 189, 248, 0.10)",
          },
          Menu: {
            darkItemBg: "transparent",
            darkSubMenuItemBg: "transparent",
            darkItemSelectedBg: "rgba(46, 242, 196, 0.12)",
            darkItemSelectedColor: "#2ef2c4",
            darkItemColor: "#89a5c4",
            darkItemHoverColor: "#eaf4ff",
            darkItemHoverBg: "rgba(56, 189, 248, 0.08)",
          },
          Drawer: {
            colorBgElevated: "#081426",
          },
          Modal: {
            contentBg: "#0a1930",
            headerBg: "#0a1930",
          },
          Select: {
            colorBgContainer: "#071324",
            colorBgElevated: "#0c1d36",
            optionSelectedBg: "rgba(46, 242, 196, 0.14)",
          },
          Input: {
            colorBgContainer: "#071324",
          },
          DatePicker: {
            colorBgContainer: "#071324",
            colorBgElevated: "#0c1d36",
          },
          Segmented: {
            trackBg: "#061121",
            itemSelectedBg: "linear-gradient(135deg, rgba(46,242,196,0.22), rgba(56,189,248,0.22))",
            itemSelectedColor: "#2ef2c4",
            itemColor: "#8aa5c4",
          },
        },
      }}
    >
      <App />
    </ConfigProvider>
  </React.StrictMode>,
);
