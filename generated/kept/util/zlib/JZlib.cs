using System;
/*
 * $Id: JZlib.cs,v 1.3 2011-02-15 05:46:04 bouncy Exp $
 *
Copyright (c) 2000,2001,2002,2003 ymnk, JCraft,Inc. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

  1. Redistributions of source code must retain the above copyright notice,
     this list of conditions and the following disclaimer.

  2. Redistributions in binary form must reproduce the above copyright
     notice, this list of conditions and the following disclaimer in
     the documentation and/or other materials provided with the distribution.

  3. The names of the authors may not be used to endorse or promote products
     derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESSED OR IMPLIED WARRANTIES,
INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND
FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL JCRAFT,
INC. OR ANY CONTRIBUTORS TO THIS SOFTWARE BE LIABLE FOR ANY DIRECT, INDIRECT,
INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA,
OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE,
EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
/*
 * This program is based on zlib-1.1.3, so all credit should go authors
 * Jean-loup Gailly(jloup@gzip.org) and Mark Adler(madler@alumni.caltech.edu)
 * and contributors of zlib.
 */

namespace Org.BouncyCastle.Utilities.Zlib
{
    /// <summary>Constants and helpers of the zlib implementation (a port of JZlib).</summary>
    public sealed class JZlib
    {
        private const string _version="1.0.7";
        /// <summary>Get the version of the zlib implementation.</summary>
        /// <returns>The version string.</returns>
        public static string version()
        {
            return _version;
        }

        /// <summary>The <c>Z_NO_COMPRESSION</c> constant, with the value <c>0</c>.</summary>
        // compression levels
        public const int ZNoCompression=0;
        /// <summary>The <c>Z_BEST_SPEED</c> constant, with the value <c>1</c>.</summary>
        public const int ZBestSpeed=1;
        /// <summary>The <c>Z_BEST_COMPRESSION</c> constant, with the value <c>9</c>.</summary>
        public const int ZBestCompression=9;
        /// <summary>The <c>Z_DEFAULT_COMPRESSION</c> constant, with the value <c>-1</c>.</summary>
        public const int ZDefaultCompression=-1;

        /// <summary>The <c>Z_FILTERED</c> constant, with the value <c>1</c>.</summary>
        // compression strategy
        public const int ZFiltered=1;
        /// <summary>The <c>Z_HUFFMAN_ONLY</c> constant, with the value <c>2</c>.</summary>
        public const int ZHuffmanOnly=2;
        /// <summary>The <c>Z_DEFAULT_STRATEGY</c> constant, with the value <c>0</c>.</summary>
        public const int ZDefaultStrategy=0;

        /// <summary>The <c>Z_NO_FLUSH</c> constant, with the value <c>0</c>.</summary>
        public const int ZNoFlush=0;
        /// <summary>The <c>Z_PARTIAL_FLUSH</c> constant, with the value <c>1</c>.</summary>
        public const int ZPartialFlush=1;
        /// <summary>The <c>Z_SYNC_FLUSH</c> constant, with the value <c>2</c>.</summary>
        public const int ZSyncFlush=2;
        /// <summary>The <c>Z_FULL_FLUSH</c> constant, with the value <c>3</c>.</summary>
        public const int ZFullFlush=3;
        /// <summary>The <c>Z_FINISH</c> constant, with the value <c>4</c>.</summary>
        public const int ZFinish=4;

        /// <summary>The <c>Z_OK</c> constant, with the value <c>0</c>.</summary>
        public const int ZOk=0;
        /// <summary>The <c>Z_STREAM_END</c> constant, with the value <c>1</c>.</summary>
        public const int ZStreamEnd=1;
        /// <summary>The <c>Z_NEED_DICT</c> constant, with the value <c>2</c>.</summary>
        public const int ZNeedDict=2;
        /// <summary>The <c>Z_ERRNO</c> constant, with the value <c>-1</c>.</summary>
        public const int ZErrno=-1;
        /// <summary>The <c>Z_STREAM_ERROR</c> constant, with the value <c>-2</c>.</summary>
        public const int ZStreamError=-2;
        /// <summary>The <c>Z_DATA_ERROR</c> constant, with the value <c>-3</c>.</summary>
        public const int ZDataError=-3;
        /// <summary>The <c>Z_MEM_ERROR</c> constant, with the value <c>-4</c>.</summary>
        public const int ZMemError=-4;
        /// <summary>The <c>Z_BUF_ERROR</c> constant, with the value <c>-5</c>.</summary>
        public const int ZBufError=-5;
        /// <summary>The <c>Z_VERSION_ERROR</c> constant, with the value <c>-6</c>.</summary>
        public const int ZVersionError=-6;
    }
}
