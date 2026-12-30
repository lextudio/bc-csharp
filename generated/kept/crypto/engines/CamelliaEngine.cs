using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;

namespace Org.BouncyCastle.Crypto.Engines
{
    partial class CamelliaEngine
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

        private static void camelliaFLs(uint[] s, uint[] fkey, int keyoff)
        {

            s[1] ^= leftRotate(s[0] & fkey[0 + keyoff], 1);
            s[0] ^= fkey[1 + keyoff] | s[1];

            s[2] ^= fkey[3 + keyoff] | s[3];
            s[3] ^= leftRotate(fkey[2 + keyoff] & s[2], 1);
        }
    }
}
