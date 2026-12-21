package anthropic

import (
	"github.com/relux-works/curator-runtime-go/pkg/vendorplugin"
	"github.com/relux-works/curator-runtime-go/pkg/vendorplugin/benchdata"
)

// Model facts are declared once in benchdata; this adapter adds runtime types.
var models = vendorplugin.ModelsFromBenchdata(benchdata.AnthropicModels())
