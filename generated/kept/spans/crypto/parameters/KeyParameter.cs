using System;
using System.Buffers;
using Org.BouncyCastle.Utilities;
namespace Org.BouncyCastle.Crypto.Parameters {
partial class KeyParameter {
	public KeyParameter(ReadOnlySpan<byte> key) : this(key.ToArray()) { }
}
}
