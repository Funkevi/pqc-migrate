module example.com/vulnerable

go 1.24

godebug tlsmlkem=0 // EXPECT: go-godebug-disables-mlkem
