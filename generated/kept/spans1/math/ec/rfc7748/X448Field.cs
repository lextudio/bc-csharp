using System;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
using Org.BouncyCastle.Math.Raw;
namespace Org.BouncyCastle.Math.EC.Rfc7748 {
partial class X448Field {
	public static void Inv(ReadOnlySpan<uint> x, Span<uint> z) {
		var x_ = x.ToArray();
		var z_ = z.ToArray();
		Inv(x_, z_);
		z_.CopyTo(z);
	}
	public static void InvVar(ReadOnlySpan<uint> x, Span<uint> z) {
		var x_ = x.ToArray();
		var z_ = z.ToArray();
		InvVar(x_, z_);
		z_.CopyTo(z);
	}
	public static void Sub(ReadOnlySpan<uint> x, ReadOnlySpan<uint> y, Span<uint> z) {
		var x_ = x.ToArray();
		var y_ = y.ToArray();
		var z_ = z.ToArray();
		Sub(x_, y_, z_);
		z_.CopyTo(z);
	}
}
}
