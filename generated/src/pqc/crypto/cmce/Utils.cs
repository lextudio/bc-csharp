namespace Org.BouncyCastle.Pqc.Crypto.Cmce;

using Org.BouncyCastle.Sharpen;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

internal partial class Utils {
	//working
	//field: 3373 3828 2097 962 3204 2740 2724 50 1397 1050 2261 4020 3204 1298 166 697 3967 935 1349 3845 2674 2338 2708 2915 2348 2401 1436 3875 202 1248 3190 312 1087 1820 883 3313 1313 878 1455 2878 1477 2067 309 2219 2909 3665 3171 2419 3449 2562 1093 1107 6 847 859 2999 2103 3201 3519 3424 195 148 588 3745
	// ef4
	//
	//load
	//field: 3373 4084 2097 4034 3972 4020 4004 50 1397 1050 4053 4020 3972 1298 4006 4025 3967 4007 1349 3845 2674 2338 3988 2915 2348 2401 3996 3875 4042 4064 3190 312 1087 1820 883 4081 1313 878 4015 2878 4037 2067 309 4011 2909 3665 3171 2419 3449 2562 1093 1107 6 847 859 4023 2103 3969 4031 3424 4035 3988 588 4001
	internal static void StoreGF(byte[] dest, int offset, ushort a) {
		short a_ = unchecked((short)(a));
		dest[offset + 0] = (byte)(a_ & 0xFF);
		dest[offset + 1] = (byte)(a_ >> 8);
	}

	internal static ushort LoadGF(byte[] src, int offset, int gfmask) {
		//        byte[] temp = Arrays.copyOfRange(src, offset, offset + 2);
		//        temp[1] &= 0xf; // java signed bits calculation
		return unchecked((ushort)((short)(Pack.LittleEndianToShort(src, offset) & gfmask)));
		//        short a;
		//        a = src[offset + 1];
		//        a <<= 8;
		//        a |= src[offset];
		//        return (short) a; //(a & gfmask);
	}

	internal static uint Load4(byte[] @in, int offset) {
		//TODO make this without using Pack
		return unchecked((uint)(Pack.LittleEndianToInt(@in, offset)));
		//        int i;
		//        int ret = in[3+offset];
		//
		//        for (i = 2; i >= 0; i--)
		//        {
		//            ret <<= 8;
		//            ret |= in[i+offset];
		//        }
		//        return ret;
	}

	internal static void Store8(byte[] @out, int offset, ulong @in) {
		long in_ = unchecked((long)(@in));
		@out[offset + 0] = (byte)((in_ >> 0x00) & 0xFF);
		@out[offset + 1] = (byte)((in_ >> 0x08) & 0xFF);
		@out[offset + 2] = (byte)((in_ >> 0x10) & 0xFF);
		@out[offset + 3] = (byte)((in_ >> 0x18) & 0xFF);
		@out[offset + 4] = (byte)((in_ >> 0x20) & 0xFF);
		@out[offset + 5] = (byte)((in_ >> 0x28) & 0xFF);
		@out[offset + 6] = (byte)((in_ >> 0x30) & 0xFF);
		@out[offset + 7] = (byte)((in_ >> 0x38) & 0xFF);
	}

	internal static ulong Load8(byte[] @in, int offset) {
		//TODO make this without using Pack
		return unchecked((ulong)(Pack.LittleEndianToLong(@in, offset)));
		//        int i;
		//        long ret = in[7];
		//
		//        for (i = 6; i >= 0; i--)
		//        {
		//            ret <<= 8;
		//            ret |= in[i];
		//        }
		//
		//        return ret;
	}

	internal static ushort Bitrev(ushort a, int GFBITS) {
		short a_ = unchecked((short)(a));
		a_ = (short)(((a_ & 0x00FF) << 8) | ((a_ & 0xFF00) >> 8));
		a_ = (short)(((a_ & 0x0F0F) << 4) | ((a_ & 0xF0F0) >> 4));
		a_ = (short)(((a_ & 0x3333) << 2) | ((a_ & 0xCCCC) >> 2));
		a_ = (short)(((a_ & 0x5555) << 1) | ((a_ & 0xAAAA) >> 1));
		if (GFBITS == 12) {
			return unchecked((ushort)((short)(a_ >> 4)));
		}
		return unchecked((ushort)((short)(a_ >> 3)));
	}
}
