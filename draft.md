# Keywords

## User

人間のユーザーを表す。

- ユーザー単位でのAgentに与えるリソースを定義できる。これはPermissionSetによってEnvironmentと紐づける。
  - 例: UserSecret, UserMCP, UserGithubToken
- Permission Requestのためにメッセンジャーのアカウントと連携する
  - 単純化のため初期版では固定のIDを入力して連携する(mondenkind自体はWeb UIを持たないため)

## Group

ユーザーの集合を表す。特定のユーザーに属するわけではない、共用のエージェントなどに利用する。

- グループ単位でAgentに与えるリソースを定義できる

単純化のためまずはGroup内のユーザーは均一とし、Group内なら誰でも承認ができる。

## Resource

IsolatedEnvironmentからアクセス可能になるリソースのこと。シークレット・ネットワークの接続・MCPなどが含まれる。

## IsolatedEnvironment

隔離される環境そのものを表わす。対象のIPによって識別される。
UserまたはGroupの所属となり、Userの所属の場合にはUserのリソースを、Groupの所属の場合にはGroupのリソースを使うPermissionSetを利用できる。ここでGroup内のUserのリソースは利用できない。
追加で複数のGroupのリソースを利用するように設定できる。この場合は、PermissionRequestは所属するUserまたはGroupに行なわれる。

## PermissionSet

IsolatedEnvironmentからアクセス可能となるリソースの集合。
Envionmentの中から追加のリクエストを行なうことができる。
