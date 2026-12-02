/* Copyright (C) 2014-2026 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 * 
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 */
using System;
using System.Collections.Generic;
using SMBLibrary.RPC;
using SMBLibrary.Services;
using Utilities;

namespace SMBLibrary.Client
{
    public class ServerServiceHelper
    {
        public static List<string> ListShares(INTFileStore namedPipeShare, ShareType? shareType, out NTStatus status)
        {
            return ListShares(namedPipeShare, "*", shareType, out status);
        }

        /// <param name="serverName">
        /// When a Windows Server host is using Failover Cluster and Cluster Shared Volumes, each of those CSV file shares is associated
        /// with a specific host name associated with the cluster and is not accessible using the node IP address or node host name.
        /// </param>
        public static List<string> ListShares(INTFileStore namedPipeShare, string serverName, ShareType? shareType, out NTStatus status)
        {
            object pipeHandle;
            int maxTransmitFragmentSize;
            status = NamedPipeHelper.BindPipe(namedPipeShare, ServerService.ServicePipeName, ServerService.ServiceInterfaceGuid, ServerService.ServiceVersion, out pipeHandle, out maxTransmitFragmentSize);
            if (status != NTStatus.STATUS_SUCCESS)
            {
                return null;
            }

            NetrShareEnumRequest shareEnumRequest = new NetrShareEnumRequest();
            shareEnumRequest.InfoStruct = new ShareEnum();
            shareEnumRequest.InfoStruct.Level = 1;
            shareEnumRequest.InfoStruct.Info = new ShareInfo1Container();
            shareEnumRequest.PreferedMaximumLength = UInt32.MaxValue;
            shareEnumRequest.ServerName = @"\\" + serverName;
            RequestPDU requestPDU = new RequestPDU();
            requestPDU.Flags = PacketFlags.FirstFragment | PacketFlags.LastFragment;
            requestPDU.DataRepresentation.CharacterFormat = CharacterFormat.ASCII;
            requestPDU.DataRepresentation.ByteOrder = ByteOrder.LittleEndian;
            requestPDU.DataRepresentation.FloatingPointRepresentation = FloatingPointRepresentation.IEEE;
            requestPDU.OpNum = (ushort)ServerServiceOpName.NetrShareEnum;
            requestPDU.Data = shareEnumRequest.GetBytes();
            requestPDU.AllocationHint = (uint)requestPDU.Data.Length;
            byte[] input = requestPDU.GetBytes();
            byte[] output;
            int maxOutputLength = maxTransmitFragmentSize;
            status = namedPipeShare.DeviceIOControl(pipeHandle, (uint)IoControlCode.FSCTL_PIPE_TRANSCEIVE, input, out output, maxOutputLength);
            // [MS-SMB2] 3.3.4.4 clarifies that STATUS_BUFFER_OVERFLOW response to a FSCTL_PIPE_TRANSCEIVE request does not indicate an error
            if (status != NTStatus.STATUS_SUCCESS && status != NTStatus.STATUS_BUFFER_OVERFLOW)
            {
                return null;
            }
            ResponsePDU responsePDU = RPCPDU.GetPDU(output, 0) as ResponsePDU;
            if (responsePDU == null)
            {
                status = NTStatus.STATUS_NOT_SUPPORTED;
                return null;
            }

            byte[] responseData = responsePDU.Data;
            while ((responsePDU.Flags & PacketFlags.LastFragment) == 0)
            {
                status = namedPipeShare.ReadFile(out output, pipeHandle, 0, maxOutputLength);
                if (status != NTStatus.STATUS_SUCCESS)
                {
                    return null;
                }
                responsePDU = RPCPDU.GetPDU(output, 0) as ResponsePDU;
                if (responsePDU == null)
                {
                    status = NTStatus.STATUS_NOT_SUPPORTED;
                    return null;
                }
                responseData = ByteUtils.Concatenate(responseData, responsePDU.Data);
            }
            namedPipeShare.CloseFile(pipeHandle);
            NetrShareEnumResponse shareEnumResponse = new NetrShareEnumResponse(responseData);
            ShareInfo1Container shareInfo1 = shareEnumResponse.InfoStruct.Info as ShareInfo1Container;
            if (shareInfo1 == null || shareInfo1.Entries == null)
            {
                if (shareEnumResponse.Result == Win32Error.ERROR_ACCESS_DENIED)
                {
                    status = NTStatus.STATUS_ACCESS_DENIED;
                }
                else
                {
                    status = NTStatus.STATUS_NOT_SUPPORTED;
                }
                return null;
            }

            List<string> result = new List<string>();
            foreach (ShareInfo1Entry entry in shareInfo1.Entries)
            {
                if (!shareType.HasValue || shareType.Value == entry.ShareType.ShareType)
                {
                    result.Add(entry.NetName.Value);
                }
            }
            return result;
        }

        /// <summary>
        /// Queries [MS-SRVS] NetrShareGetInfo level 2 (SHARE_INFO_2) for <paramref name="shareName"/>.
        /// <see cref="ShareInfo2Entry.MaxUses"/> is the server-configured maximum number of concurrent
        /// connections to the share (<see cref="ShareInfo2Entry.UnlimitedConnections"/> = no limit),
        /// <see cref="ShareInfo2Entry.CurrentUses"/> the number currently in use (all clients).
        /// Windows only returns level 2 to administrators / server operators; other users get
        /// STATUS_ACCESS_DENIED.
        /// </summary>
        public static ShareInfo2Entry GetShareInfo2(INTFileStore namedPipeShare, string serverName, string shareName, out NTStatus status)
        {
            object pipeHandle;
            int maxTransmitFragmentSize;
            status = NamedPipeHelper.BindPipe(namedPipeShare, ServerService.ServicePipeName, ServerService.ServiceInterfaceGuid, ServerService.ServiceVersion, out pipeHandle, out maxTransmitFragmentSize);
            if (status != NTStatus.STATUS_SUCCESS)
            {
                return null;
            }

            try
            {
                NetrShareGetInfoRequest getInfoRequest = new NetrShareGetInfoRequest();
                getInfoRequest.ServerName = @"\\" + serverName;
                getInfoRequest.NetName = shareName;
                getInfoRequest.Level = 2;
                RequestPDU requestPDU = new RequestPDU();
                requestPDU.Flags = PacketFlags.FirstFragment | PacketFlags.LastFragment;
                requestPDU.DataRepresentation.CharacterFormat = CharacterFormat.ASCII;
                requestPDU.DataRepresentation.ByteOrder = ByteOrder.LittleEndian;
                requestPDU.DataRepresentation.FloatingPointRepresentation = FloatingPointRepresentation.IEEE;
                requestPDU.OpNum = (ushort)ServerServiceOpName.NetrShareGetInfo;
                requestPDU.Data = getInfoRequest.GetBytes();
                requestPDU.AllocationHint = (uint)requestPDU.Data.Length;
                byte[] input = requestPDU.GetBytes();
                byte[] output;
                status = namedPipeShare.DeviceIOControl(pipeHandle, (uint)IoControlCode.FSCTL_PIPE_TRANSCEIVE, input, out output, maxTransmitFragmentSize);
                if (status != NTStatus.STATUS_SUCCESS && status != NTStatus.STATUS_BUFFER_OVERFLOW)
                {
                    return null;
                }

                ResponsePDU responsePDU = RPCPDU.GetPDU(output, 0) as ResponsePDU;
                if (responsePDU == null)
                {
                    status = NTStatus.STATUS_NOT_SUPPORTED;
                    return null;
                }

                byte[] responseData = responsePDU.Data;
                while ((responsePDU.Flags & PacketFlags.LastFragment) == 0)
                {
                    status = namedPipeShare.ReadFile(out output, pipeHandle, 0, maxTransmitFragmentSize);
                    if (status != NTStatus.STATUS_SUCCESS)
                    {
                        return null;
                    }
                    responsePDU = RPCPDU.GetPDU(output, 0) as ResponsePDU;
                    if (responsePDU == null)
                    {
                        status = NTStatus.STATUS_NOT_SUPPORTED;
                        return null;
                    }
                    responseData = ByteUtils.Concatenate(responseData, responsePDU.Data);
                }

                NetrShareGetInfoResponse getInfoResponse = new NetrShareGetInfoResponse(responseData);
                ShareInfo2Entry info2 = getInfoResponse.InfoStruct.Info as ShareInfo2Entry;
                if (getInfoResponse.Result != Win32Error.ERROR_SUCCESS || info2 == null)
                {
                    status = getInfoResponse.Result == Win32Error.ERROR_ACCESS_DENIED ? NTStatus.STATUS_ACCESS_DENIED : NTStatus.STATUS_NOT_SUPPORTED;
                    return null;
                }

                status = NTStatus.STATUS_SUCCESS;
                return info2;
            }
            finally
            {
                namedPipeShare.CloseFile(pipeHandle);
            }
        }
    }
}
