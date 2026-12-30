using System;
using System.Buffers.Binary;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
using Org.BouncyCastle.Math.Raw;
namespace Org.BouncyCastle.Math.EC.Rfc7748 {
partial class X25519Field {
	public static void Inv(ReadOnlySpan<int> x, Span<int> z) {
		var x_ = x.ToArray();
		var z_ = z.ToArray();
		Inv(x_, z_);
		z_.CopyTo(z);
	}
	public static void InvVar(ReadOnlySpan<int> x, Span<int> z) {
		var x_ = x.ToArray();
		var z_ = z.ToArray();
		InvVar(x_, z_);
		z_.CopyTo(z);
	}
}
}
