// FIXTURE-RULES: CODE_INJECTION
const express = require("express");
const ejs = require("ejs");
const pug = require("pug");
const _ = require("lodash");
const app = express();

app.get("/preview", (req, res) => {
  const tpl = req.query.template;
  res.send(ejs.render(tpl, { user: "x" })); // EXPECT: CODE_INJECTION
  res.send(pug.compile(tpl)()); // EXPECT: CODE_INJECTION
  res.send(_.template(tpl)({})); // EXPECT: CODE_INJECTION
  res.send(ejs.render("<b><%= name %></b>", { name: req.query.name })); // SAFE: fixed template, data only
  res.render("preview", { tpl }); // SAFE: view name is fixed
});

angular.module("app", []).controller("Ctrl", function ($scope, $compile) {
  $scope.$eval(location.search); // EXPECT: CODE_INJECTION
  $compile(window.location.hash); // EXPECT: CODE_INJECTION
  $scope.$eval("count + 1"); // SAFE: constant expression
  $scope.$watch("items.length", function () {}); // SAFE
});
