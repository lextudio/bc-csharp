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
	private static PublicPoint GeneratePublicPoint(ReadOnlySpan<byte> h) {
		var h_ = h.ToArray();
		var result_ = GeneratePublicPoint(h_, 0);
		return result_;
	}
	private static bool ImplVerify(ReadOnlySpan<byte> sig, ReadOnlySpan<byte> pk, byte[] ctx, byte phflag, ReadOnlySpan<byte> m) {
		var sig_ = sig.ToArray();
		var pk_ = pk.ToArray();
		var m_ = m.ToArray();
		var result_ = ImplVerify(sig_, 0, pk_, 0, ctx, phflag, m_, 0, m.Length);
		return result_;
	}
	private static void ScalarMultBaseEncoded(ReadOnlySpan<byte> k, Span<byte> r) {
		var k_ = k.ToArray();
		var r_ = r.ToArray();
		ScalarMultBaseEncoded(k_, r_, 0);
		r_.CopyTo(r);
	}
	public static bool ValidatePublicKeyFull(ReadOnlySpan<byte> pk) {
		var pk_ = pk.ToArray();
		var result_ = ValidatePublicKeyFull(pk_, 0);
		return result_;
	}
	public static PublicPoint ValidatePublicKeyFullExport(ReadOnlySpan<byte> pk) {
		var pk_ = pk.ToArray();
		var result_ = ValidatePublicKeyFullExport(pk_, 0);
		return result_;
	}
	public static bool ValidatePublicKeyPartial(ReadOnlySpan<byte> pk) {
		var pk_ = pk.ToArray();
		var result_ = ValidatePublicKeyPartial(pk_, 0);
		return result_;
	}
	public static PublicPoint ValidatePublicKeyPartialExport(ReadOnlySpan<byte> pk) {
		var pk_ = pk.ToArray();
		var result_ = ValidatePublicKeyPartialExport(pk_, 0);
		return result_;
	}
}
}
