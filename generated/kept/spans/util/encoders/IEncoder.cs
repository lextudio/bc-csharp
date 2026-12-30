using System;
using System.IO;
namespace Org.BouncyCastle.Utilities.Encoders {
partial interface IEncoder {
	int Encode(ReadOnlySpan<byte> data, Stream outStream) {
		var data_ = data.ToArray();
		var result_ = Encode(data_, 0, data.Length, outStream);
		return result_;
	}
	int Decode(ReadOnlySpan<byte> data, Stream outStream) {
		var data_ = data.ToArray();
		var result_ = Decode(data_, 0, data.Length, outStream);
		return result_;
	}
}
}
