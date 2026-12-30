using System;
using System.Diagnostics;
using Org.BouncyCastle.Math.EC.Rfc8032;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
namespace Org.BouncyCastle.Math.EC.Rfc7748 {
partial class X25519 {
	public static void ScalarMultBase(ReadOnlySpan<byte> k, Span<byte> r) {
		var k_ = k.ToArray();
		var r_ = r.ToArray();
		ScalarMultBase(k_, 0, r_, 0);
		r_.CopyTo(r);
	}
}
}
