using System;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto.IO;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;
namespace Org.BouncyCastle.Crypto.Agreement.Kdf {
partial class DHKekGenerator {
	public int GenerateBytes(Span<byte> output) {
		var output_ = output.ToArray();
		var result_ = GenerateBytes(output_, 0, output.Length);
		output_.CopyTo(output);
		return result_;
	}
}
}
