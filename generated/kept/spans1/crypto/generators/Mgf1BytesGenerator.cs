using System;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
namespace Org.BouncyCastle.Crypto.Generators {
partial class Mgf1BytesGenerator {
	public int GenerateBytes(Span<byte> output) {
		var output_ = output.ToArray();
		var result_ = GenerateBytes(output_, 0, output.Length);
		output_.CopyTo(output);
		return result_;
	}
}
}
