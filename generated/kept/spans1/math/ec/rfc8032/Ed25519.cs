using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Math.EC.Rfc7748;
using Org.BouncyCastle.Math.Raw;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
namespace Org.BouncyCastle.Math.EC.Rfc8032 {
partial class Ed25519 {
	private static bool CheckPointFullVar(ReadOnlySpan<byte> p) {
		var p_ = p.ToArray();
		var result_ = CheckPointFullVar(p_);
		return result_;
	}
	public static void EncodePublicPoint(PublicPoint publicPoint, Span<byte> pk) {
		var pk_ = pk.ToArray();
		EncodePublicPoint(publicPoint, pk_, 0);
		pk_.CopyTo(pk);
	}
	private static bool ImplVerify(ReadOnlySpan<byte> sig, PublicPoint publicPoint, byte[] ctx, byte phflag, ReadOnlySpan<byte> m) {
		var sig_ = sig.ToArray();
		var m_ = m.ToArray();
		var result_ = ImplVerify(sig_, 0, publicPoint, ctx, phflag, m_, 0, m.Length);
		return result_;
	}
}
}
