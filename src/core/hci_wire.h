// HCI numbers, each checked against the Bluetooth Core Specification 6.0. Section numbers
// are Vol 4 Part E unless stated.
#pragma once
#include <stdint.h>

#define BH_OP(ogf, ocf) ((uint16_t)(((ogf) << 10) | (ocf))) // 5.4.1

// Link control, 7.1
#define BH_OP_INQUIRY BH_OP(0x01, 0x0001)                    // 7.1.1
#define BH_OP_INQUIRY_CANCEL BH_OP(0x01, 0x0002)             // 7.1.2
#define BH_OP_CREATE_CONNECTION BH_OP(0x01, 0x0005)          // 7.1.5
#define BH_OP_DISCONNECT BH_OP(0x01, 0x0006)                 // 7.1.6
#define BH_OP_CREATE_CONNECTION_CANCEL BH_OP(0x01, 0x0008)   // 7.1.7
#define BH_OP_ACCEPT_CONNECTION_REQUEST BH_OP(0x01, 0x0009)  // 7.1.8
#define BH_OP_REJECT_CONNECTION_REQUEST BH_OP(0x01, 0x000A)  // 7.1.9
#define BH_OP_LINK_KEY_REPLY BH_OP(0x01, 0x000B)             // 7.1.10
#define BH_OP_LINK_KEY_NEGATIVE_REPLY BH_OP(0x01, 0x000C)    // 7.1.11
#define BH_OP_PIN_CODE_REPLY BH_OP(0x01, 0x000D)             // 7.1.12
#define BH_OP_PIN_CODE_NEGATIVE_REPLY BH_OP(0x01, 0x000E)    // 7.1.13
#define BH_OP_AUTHENTICATION_REQUESTED BH_OP(0x01, 0x0011)   // 7.1.15
#define BH_OP_SET_CONNECTION_ENCRYPTION BH_OP(0x01, 0x0013)  // 7.1.16
#define BH_OP_REMOTE_NAME_REQUEST BH_OP(0x01, 0x0019)        // 7.1.19
#define BH_OP_REMOTE_NAME_CANCEL BH_OP(0x01, 0x001A)         // 7.1.20
#define BH_OP_READ_REMOTE_EXTENDED_FEATURES BH_OP(0x01, 0x001C) // 7.1.22
#define BH_OP_REJECT_SYNC_CONNECTION BH_OP(0x01, 0x002A)     // 7.1.28
#define BH_OP_IO_CAPABILITY_REPLY BH_OP(0x01, 0x002B)        // 7.1.29
#define BH_OP_USER_CONFIRMATION_REPLY BH_OP(0x01, 0x002C)    // 7.1.30
#define BH_OP_USER_CONFIRMATION_NEGATIVE_REPLY BH_OP(0x01, 0x002D) // 7.1.31
#define BH_OP_USER_PASSKEY_REPLY BH_OP(0x01, 0x002E)         // 7.1.32
#define BH_OP_USER_PASSKEY_NEGATIVE_REPLY BH_OP(0x01, 0x002F) // 7.1.33
#define BH_OP_IO_CAPABILITY_NEGATIVE_REPLY BH_OP(0x01, 0x0034) // 7.1.36
// Controller and baseband, 7.3
#define BH_OP_SET_EVENT_MASK BH_OP(0x03, 0x0001)             // 7.3.1
#define BH_OP_RESET BH_OP(0x03, 0x0003)                      // 7.3.2
#define BH_OP_WRITE_LOCAL_NAME BH_OP(0x03, 0x0013)           // 7.3.11
#define BH_OP_WRITE_SCAN_ENABLE BH_OP(0x03, 0x001A)          // 7.3.18 (sent only for bh_link_connectable)
#define BH_OP_READ_CLASS_OF_DEVICE BH_OP(0x03, 0x0023)       // 7.3.25
#define BH_OP_WRITE_INQUIRY_MODE BH_OP(0x03, 0x0045)         // 7.3.50
#define BH_OP_WRITE_EXTENDED_INQUIRY BH_OP(0x03, 0x0052)     // 7.3.56
#define BH_OP_WRITE_SIMPLE_PAIRING_MODE BH_OP(0x03, 0x0056)  // 7.3.59
#define BH_OP_WRITE_LE_HOST_SUPPORT BH_OP(0x03, 0x006D)      // 7.3.79
#define BH_OP_WRITE_SC_HOST_SUPPORT BH_OP(0x03, 0x007A)      // 7.3.92
// Informational parameters, 7.4
#define BH_OP_READ_LOCAL_VERSION BH_OP(0x04, 0x0001)         // 7.4.1
#define BH_OP_READ_LOCAL_COMMANDS BH_OP(0x04, 0x0002)        // 7.4.2
#define BH_OP_READ_LOCAL_FEATURES BH_OP(0x04, 0x0003)        // 7.4.3
#define BH_OP_READ_BUFFER_SIZE BH_OP(0x04, 0x0005)           // 7.4.5
#define BH_OP_READ_BD_ADDR BH_OP(0x04, 0x0009)               // 7.4.6
// Status parameters, 7.5 (OGF 0x05)
#define BH_OP_READ_ENCRYPTION_KEY_SIZE BH_OP(0x05, 0x0008)   // 7.5.7
// LE, 7.8
#define BH_OP_LE_SET_EVENT_MASK BH_OP(0x08, 0x0001)          // 7.8.1
#define BH_OP_LE_READ_BUFFER_SIZE BH_OP(0x08, 0x0002)        // 7.8.2
#define BH_OP_LE_READ_LOCAL_FEATURES BH_OP(0x08, 0x0003)     // 7.8.3
#define BH_OP_LE_SET_RANDOM_ADDRESS BH_OP(0x08, 0x0005)      // 7.8.4
#define BH_OP_LE_SET_SCAN_PARAMETERS BH_OP(0x08, 0x000B)     // 7.8.10
#define BH_OP_LE_SET_SCAN_ENABLE BH_OP(0x08, 0x000C)         // 7.8.11
#define BH_OP_LE_CREATE_CONNECTION BH_OP(0x08, 0x000D)       // 7.8.12
#define BH_OP_LE_CREATE_CONNECTION_CANCEL BH_OP(0x08, 0x000E) // 7.8.13
#define BH_OP_LE_READ_ACCEPT_LIST_SIZE BH_OP(0x08, 0x000F)   // 7.8.14
#define BH_OP_LE_CONNECTION_UPDATE BH_OP(0x08, 0x0013)      // 7.8.18
#define BH_OP_LE_ENABLE_ENCRYPTION BH_OP(0x08, 0x0019)       // 7.8.24
#define BH_OP_LE_LTK_REPLY BH_OP(0x08, 0x001A)               // 7.8.25
#define BH_OP_LE_LTK_NEGATIVE_REPLY BH_OP(0x08, 0x001B)      // 7.8.26

// Events, 7.7
#define BH_EV_INQUIRY_COMPLETE 0x01              // 7.7.1
#define BH_EV_INQUIRY_RESULT 0x02                // 7.7.2
#define BH_EV_CONNECTION_COMPLETE 0x03           // 7.7.3
#define BH_EV_CONNECTION_REQUEST 0x04            // 7.7.4
#define BH_EV_DISCONNECTION_COMPLETE 0x05        // 7.7.5
#define BH_EV_REMOTE_NAME_COMPLETE 0x07          // 7.7.7
#define BH_EV_AUTHENTICATION_COMPLETE 0x06       // 7.7.6
#define BH_EV_ENCRYPTION_CHANGE 0x08             // 7.7.8, [v1]
#define BH_EV_COMMAND_COMPLETE 0x0E              // 7.7.14
#define BH_EV_COMMAND_STATUS 0x0F                // 7.7.15
#define BH_EV_NUM_COMPLETED_PACKETS 0x13         // 7.7.19
#define BH_EV_PIN_CODE_REQUEST 0x16              // 7.7.22
#define BH_EV_LINK_KEY_REQUEST 0x17              // 7.7.23
#define BH_EV_LINK_KEY_NOTIFICATION 0x18         // 7.7.24
#define BH_EV_INQUIRY_RESULT_RSSI 0x22           // 7.7.33
#define BH_EV_REMOTE_EXTENDED_FEATURES 0x23      // 7.7.34
#define BH_EV_EXTENDED_INQUIRY_RESULT 0x2F       // 7.7.38
#define BH_EV_ENCRYPTION_KEY_REFRESH 0x30        // 7.7.39
#define BH_EV_IO_CAPABILITY_REQUEST 0x31         // 7.7.40
#define BH_EV_IO_CAPABILITY_RESPONSE 0x32        // 7.7.41
#define BH_EV_USER_CONFIRMATION_REQUEST 0x33     // 7.7.42
#define BH_EV_USER_PASSKEY_REQUEST 0x34          // 7.7.43
#define BH_EV_SIMPLE_PAIRING_COMPLETE 0x36       // 7.7.45
#define BH_EV_USER_PASSKEY_NOTIFICATION 0x3B     // 7.7.48
#define BH_EV_LE_META 0x3E                       // 7.7.65
#define BH_LE_EV_CONNECTION_COMPLETE 0x01        // 7.7.65.1
#define BH_LE_EV_ADVERTISING_REPORT 0x02         // 7.7.65.2
#define BH_LE_EV_LONG_TERM_KEY_REQUEST 0x05      // 7.7.65.5

// Status codes, Vol 1 Part F 1.3
#define BH_ST_UNKNOWN_CONNECTION 0x02
#define BH_ST_PAGE_TIMEOUT 0x04
#define BH_ST_AUTHENTICATION_FAILURE 0x05
#define BH_ST_PIN_OR_KEY_MISSING 0x06
#define BH_ST_COMMAND_DISALLOWED 0x0C
#define BH_ST_CONNECTION_TIMEOUT 0x08
#define BH_ST_REJECTED_RESOURCES 0x0D
#define BH_ST_REJECTED_SECURITY 0x0E
#define BH_ST_REJECTED_ADDRESS 0x0F
#define BH_ST_ACCEPT_TIMEOUT 0x10
#define BH_ST_REMOTE_USER_TERMINATED 0x13
#define BH_ST_REMOTE_LOW_RESOURCES 0x14
#define BH_ST_REMOTE_POWER_OFF 0x15
#define BH_ST_LOCAL_HOST_TERMINATED 0x16
#define BH_ST_REPEATED_ATTEMPTS 0x17
#define BH_ST_PAIRING_NOT_ALLOWED 0x18
#define BH_ST_UNSUPPORTED_REMOTE_FEATURE 0x1A
#define BH_ST_LMP_RESPONSE_TIMEOUT 0x22
#define BH_ST_TRANSACTION_COLLISION 0x23
#define BH_ST_UNIT_KEY_PAIRING 0x29
#define BH_ST_DIFFERENT_COLLISION 0x2A
#define BH_ST_INSUFFICIENT_SECURITY 0x2F
#define BH_ST_SSP_NOT_SUPPORTED_BY_HOST 0x37
#define BH_ST_HOST_BUSY_PAIRING 0x38
#define BH_ST_BAD_CONNECTION_PARAMETERS 0x3B

// Supported_Commands positions as {octet, bit}, 6.27
#define BH_CMD_INQUIRY 0, 0
#define BH_CMD_WRITE_LOCAL_NAME 7, 0
#define BH_CMD_WRITE_EXTENDED_INQUIRY 17, 1
#define BH_CMD_WRITE_SIMPLE_PAIRING_MODE 17, 6
#define BH_CMD_WRITE_SC_HOST_SUPPORT 32, 3
#define BH_CMD_REMOTE_NAME_REQUEST 2, 3
#define BH_CMD_SET_EVENT_MASK 5, 6
#define BH_CMD_READ_CLASS_OF_DEVICE 9, 0
#define BH_CMD_WRITE_INQUIRY_MODE 12, 7
#define BH_CMD_READ_BUFFER_SIZE 14, 7
#define BH_CMD_READ_BD_ADDR 15, 1
#define BH_CMD_WRITE_LE_HOST_SUPPORT 24, 6
#define BH_CMD_LE_SET_EVENT_MASK 25, 0
#define BH_CMD_LE_READ_BUFFER_SIZE 25, 1
#define BH_CMD_LE_READ_LOCAL_FEATURES 25, 2
#define BH_CMD_LE_READ_ACCEPT_LIST_SIZE 26, 6

// LMP features as {byte, bit}, Vol 2 Part C 3.3
#define BH_FEAT_RSSI_INQUIRY 3, 6   // feature 30
#define BH_FEAT_NO_BREDR 4, 5       // feature 37, "BR/EDR Not Supported"
#define BH_FEAT_LE_CONTROLLER 4, 6  // feature 38
#define BH_FEAT_EXTENDED_INQUIRY 6, 0 // feature 48

// Set_Event_Mask (7.3.1): the default bits 0-44, and 46 Extended Inquiry Result, 47
// Encryption Key Refresh Complete, 48 to 51 IO Capability Request and Response, User
// Confirmation and User Passkey Request, 53 Simple Pairing Complete, 58 User Passkey
// Notification, 60 Remote Host Supported Features, 61 LE Meta.
#define BH_EVENT_MASK UINT64_C(0x342FDFFFFFFFFFFF)
// LE_Set_Event_Mask (7.8.1): the default, which includes connection complete, advertising
// report and (bit 4) long term key request.
#define BH_LE_EVENT_MASK UINT64_C(0x000000000000001F)

#define BH_INITIAL_CREDITS 1 // 4.4: one command outstanding until the controller says otherwise

// H4 packet indicators, Vol 4 Part A, Table 2.1
#define BH_H4_COMMAND 0x01
#define BH_H4_ACL 0x02
#define BH_H4_SCO 0x03
#define BH_H4_EVENT 0x04
#define BH_H4_ISO 0x05

// ACL header, 5.4.2: 12 bit handle, then the packet boundary flags.
#define BH_ACL_HANDLE_MASK 0x0FFFu
#define BH_ACL_PB_FIRST 0x0000u // first non-automatically-flushable
#define BH_ACL_PB_CONT 0x1000u  // continuing fragment
#define BH_ACL_PB_MASK 0x3000u
#define BH_ACL_BC_MASK 0xC000u  // broadcast flag: 0 is point to point
