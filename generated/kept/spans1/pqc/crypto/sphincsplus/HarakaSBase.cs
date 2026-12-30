using System;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Math.Raw;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Encoders;
namespace Org.BouncyCastle.Pqc.Crypto.SphincsPlus {
partial class HarakaSBase {
	internal void Haraka512Perm(Span<byte> output) {
		var output_ = output.ToArray();
		Haraka512Perm(output_);
		output_.CopyTo(output);
	}
	internal void Haraka256Perm(Span<byte> output) {
		var output_ = output.ToArray();
		Haraka256Perm(output_);
		output_.CopyTo(output);
	}
}
}
