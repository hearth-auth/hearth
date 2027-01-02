module github.com/hearth-auth/hearth/examples/go-echo

go 1.26.3

require (
	github.com/hearth-auth/hearth/sdks/go/v7 v7.0.0
	github.com/labstack/echo/v5 v5.5.0
)

require (
	github.com/apapsch/go-jsonmerge/v2 v2.0.0 // indirect
	github.com/go-jose/go-jose/v4 v4.1.9 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/oapi-codegen/runtime v1.10.1 // indirect
)

replace github.com/hearth-auth/hearth/sdks/go/v7 => ../../sdks/go
