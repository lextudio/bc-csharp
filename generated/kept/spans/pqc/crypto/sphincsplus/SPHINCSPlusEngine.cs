using System;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;
namespace Org.BouncyCastle.Pqc.Crypto.SphincsPlus {
partial class SphincsPlusEngine {
	public virtual void F(byte[] pkSeed, Adrs adrs, Span<byte> m1) {
		var m1_ = m1.ToArray();
		F(pkSeed, adrs, m1_);
		m1_.CopyTo(m1);
	}
}
}
