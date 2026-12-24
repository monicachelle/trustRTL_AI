module crc8 (
  input            clk,
  input            rst,
  input            en,
  input      [7:0] data,
  output reg [7:0] crc
);
  integer i;
  reg [7:0] c;

  always @(*) begin
    c = crc ^ data;
    for (i = 0; i < 8; i = i + 1)
      c = c[7] ? ((c << 1) ^ 8'h07) : (c << 1);
  end

  always @(posedge clk) begin
    if (rst)
      crc <= 8'hFF;
    else if (en)
      crc <= c;
  end
endmodule
