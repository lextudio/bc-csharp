using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;

namespace Org.BouncyCastle.Crypto.Engines
{
    partial class CamelliaLightEngine
    {

        private static uint rightRotate(uint x, int s)
        {
            return ((x >> s) + (x << (32 - s)));
        }

        private static uint leftRotate(uint x, int s)
        {
            return (x << s) + (x >> (32 - s));
        }

        private static void roldq(int rot, uint[] ki, int ioff, uint[] ko, int ooff)
        {
            ko[0 + ooff] = (ki[0 + ioff] << rot) | (ki[1 + ioff] >> (32 - rot));
            ko[1 + ooff] = (ki[1 + ioff] << rot) | (ki[2 + ioff] >> (32 - rot));
            ko[2 + ooff] = (ki[2 + ioff] << rot) | (ki[3 + ioff] >> (32 - rot));
            ko[3 + ooff] = (ki[3 + ioff] << rot) | (ki[0 + ioff] >> (32 - rot));
            ki[0 + ioff] = ko[0 + ooff];
            ki[1 + ioff] = ko[1 + ooff];
            ki[2 + ioff] = ko[2 + ooff];
            ki[3 + ioff] = ko[3 + ooff];
        }

        private static void decroldq(int rot, uint[] ki, int ioff, uint[] ko, int ooff)
        {
            ko[2 + ooff] = (ki[0 + ioff] << rot) | (ki[1 + ioff] >> (32 - rot));
            ko[3 + ooff] = (ki[1 + ioff] << rot) | (ki[2 + ioff] >> (32 - rot));
            ko[0 + ooff] = (ki[2 + ioff] << rot) | (ki[3 + ioff] >> (32 - rot));
            ko[1 + ooff] = (ki[3 + ioff] << rot) | (ki[0 + ioff] >> (32 - rot));
            ki[0 + ioff] = ko[2 + ooff];
            ki[1 + ioff] = ko[3 + ooff];
            ki[2 + ioff] = ko[0 + ooff];
            ki[3 + ioff] = ko[1 + ooff];
        }

        private static void roldqo32(int rot, uint[] ki, int ioff, uint[] ko, int ooff)
        {
            ko[0 + ooff] = (ki[1 + ioff] << (rot - 32)) | (ki[2 + ioff] >> (64 - rot));
            ko[1 + ooff] = (ki[2 + ioff] << (rot - 32)) | (ki[3 + ioff] >> (64 - rot));
            ko[2 + ooff] = (ki[3 + ioff] << (rot - 32)) | (ki[0 + ioff] >> (64 - rot));
            ko[3 + ooff] = (ki[0 + ioff] << (rot - 32)) | (ki[1 + ioff] >> (64 - rot));
            ki[0 + ioff] = ko[0 + ooff];
            ki[1 + ioff] = ko[1 + ooff];
            ki[2 + ioff] = ko[2 + ooff];
            ki[3 + ioff] = ko[3 + ooff];
        }

        private static void decroldqo32(int rot, uint[] ki, int ioff, uint[] ko, int ooff)
        {
            ko[2 + ooff] = (ki[1 + ioff] << (rot - 32)) | (ki[2 + ioff] >> (64 - rot));
            ko[3 + ooff] = (ki[2 + ioff] << (rot - 32)) | (ki[3 + ioff] >> (64 - rot));
            ko[0 + ooff] = (ki[3 + ioff] << (rot - 32)) | (ki[0 + ioff] >> (64 - rot));
            ko[1 + ooff] = (ki[0 + ioff] << (rot - 32)) | (ki[1 + ioff] >> (64 - rot));
            ki[0 + ioff] = ko[2 + ooff];
            ki[1 + ioff] = ko[3 + ooff];
            ki[2 + ioff] = ko[0 + ooff];
            ki[3 + ioff] = ko[1 + ooff];
        }

        private byte lRot8(byte v, int rot)
        {
            return (byte)(((uint)v << rot) | ((uint)v >> (8 - rot)));
        }

        private uint sbox2(int x)
        {
            return (uint)lRot8(SBOX1[x], 1);
        }

        private uint sbox3(int x)
        {
            return (uint)lRot8(SBOX1[x], 7);
        }

        private uint sbox4(int x)
        {
            return (uint)SBOX1[lRot8((byte)x, 1)];
        }

        private void camelliaF2(uint[] s, uint[] skey, int keyoff)
        {
            uint t1, t2, u, v;

            t1 = s[0] ^ skey[0 + keyoff];
            u = sbox4((byte)t1);
            u |= (sbox3((byte)(t1 >> 8)) << 8);
            u |= (sbox2((byte)(t1 >> 16)) << 16);
            u |= ((uint)(SBOX1[(byte)(t1 >> 24)]) << 24);

            t2 = s[1] ^ skey[1 + keyoff];
            v = (uint)SBOX1[(byte)t2];
            v |= (sbox4((byte)(t2 >> 8)) << 8);
            v |= (sbox3((byte)(t2 >> 16)) << 16);
            v |= (sbox2((byte)(t2 >> 24)) << 24);

            v = leftRotate(v, 8);
            u ^= v;
            v = leftRotate(v, 8) ^ u;
            u = rightRotate(u, 8) ^ v;
            s[2] ^= leftRotate(v, 16) ^ u;
            s[3] ^= leftRotate(u, 8);

            t1 = s[2] ^ skey[2 + keyoff];
            u = sbox4((byte)t1);
            u |= sbox3((byte)(t1 >> 8)) << 8;
            u |= sbox2((byte)(t1 >> 16)) << 16;
            u |= ((uint)SBOX1[(byte)(t1 >> 24)]) << 24;

            t2 = s[3] ^ skey[3 + keyoff];
            v = (uint)SBOX1[(byte)t2];
            v |= sbox4((byte)(t2 >> 8)) << 8;
            v |= sbox3((byte)(t2 >> 16)) << 16;
            v |= sbox2((byte)(t2 >> 24)) << 24;

            v = leftRotate(v, 8);
            u ^= v;
            v = leftRotate(v, 8) ^ u;
            u = rightRotate(u, 8) ^ v;
            s[0] ^= leftRotate(v, 16) ^ u;
            s[1] ^= leftRotate(u, 8);
        }

        private void camelliaFLs(uint[] s, uint[] fkey, int keyoff)
        {
            s[1] ^= leftRotate(s[0] & fkey[0 + keyoff], 1);
            s[0] ^= fkey[1 + keyoff] | s[1];

            s[2] ^= fkey[3 + keyoff] | s[3];
            s[3] ^= leftRotate(fkey[2 + keyoff] & s[2], 1);
        }
    }
}
