module cmd_dec (
  input            clk,
  input            rst,
  input            valid,
  input      [7:0] opcode,
  output reg       do_read,
  output reg       do_write,
  output reg       do_erase
);
  always @(posedge clk) begin
    if (rst) begin
      do_read  <= 1'b0;
      do_write <= 1'b0;
      do_erase <= 1'b0;
    end else begin
      do_read  <= valid && (opcode == 8'h03);
      do_write <= valid && (opcode == 8'h02);
      do_erase <= valid && (opcode == 8'hD8);
    end
  end
endmodule
