using System;
using Org.BouncyCastle.Security;
namespace Org.BouncyCastle.Crypto.Paddings {
partial interface IBlockCipherPadding {
	int AddPadding(Span<byte> block, int position) {
		var block_ = block.ToArray();
		var result_ = AddPadding(block_, position);
		block_.CopyTo(block);
		return result_;
	}
	int PadCount(ReadOnlySpan<byte> block) {
		var block_ = block.ToArray();
		var result_ = PadCount(block_);
		return result_;
	}
}
}
